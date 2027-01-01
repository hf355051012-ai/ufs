/*=================================================================
 * バイト範囲のロック。説明は vfs_lock.h。
 *
 * 表: VFS_LOCKS 個の項目を (fsid, ino) のハッシュの鎖でつなぐ。1 つのファイルの鎖だけを見るので、操作の手間は
 * そのファイルのロックの数に比例する(1 step 50 us の中で済む数を前提にする)。
 *
 * 段階 10(PLAN.md 7.1 の区切り D): 1,024 台の客の SMB・NFSv4・NLM のロックが 1 つの表に入るので 16,384 個に広げ、
 * 表を頭から全部見ていたところをやめた。
 *   - 鎖を 3 本にする: ファイル(key)・持ち主(owner の全体)・持ち主の組(owner の上 32 ビット = 種類と NLM の客)。
 *     どれも前後の両方につなぎ、どこからでも O(1) で外せる。
 *   - vfs_lock_owner_any(NFSv4 の lock-owner を捨てるとき)は持ち主の鎖、vfs_lock_group_any(NLM の客の片付け)は組の鎖を見る。
 *   - vfs_lock_release_if(客を捨てる・再起動の模擬)は、使っている印のビット表と持ち主の影(8 バイト / 個)だけを順に見て、
 *     当たったものだけ本体に触る(16,384 個でビット表 2 KiB + 使っている数 x 8 バイト)。
 *
 * 段階 29.4: 鎖の頭を区画ごとに分けた(vfs_part.h)。ファイルで決まる操作(置く・外す・調べる)は、そのファイルの区画の鎖だけを触るので、
 * 区画の違うファイルの操作は、別のコアで同時に進められる。段階 29.5c: ここの関数が区画のロックを取る(呼ぶ側が持っていてもよい)。
 * 区画をまたぐ vfs_lock_owner_any / group_any / release_if は、区画を 1 つずつ取る。全部を捨てる vfs_lock_clear は独占で行う。
 * notify の口(NLM の待ちの見直しの印)は、区画のロックを持ったまま呼ぶ。
 * ===============================================================*/
#include "vfs_undo.h"   /* 一番初めに(書き込みの記録。段階 29.6a)*/
#include "vfs.h"
#include "vfs_fwd.h"
#include "vfs_lock.h"
#include "vfs_part.h"
#include "kpool.h"

void (*vfs_stall_hook)(void);   /* vfs.h */
#include "klib.h"

#define NONE VFS_LOCKS   /* 番号: 無い */
#define VFS_LOCK_OHASH 4096u   /* 持ち主・持ち主の組の桶 */

typedef struct {
    uint8_t    in_use;
    uint8_t    type;
    uint16_t   next, prev;    /* ファイルの鎖(番号 + 1。0 = 終わり)*/
    uint16_t   onext, oprev;  /* 持ち主の鎖 */
    uint16_t   gnext, gprev;  /* 持ち主の組の鎖 */
    vfs_lkey_t key;
    uint64_t   owner;
    uint64_t   start, end;
} lk_t;

static lk_t     s_lk[VFS_LOCKS];
/* 鎖の頭は区画ごと(vfs_part.h。段階 29.4)。番号 + 1 を 16 ビットで持つ(0 = 終わり。0 で埋めた表が空の鎖になる)*/
static uint16_t s_head[VPART_MAX][VFS_LOCK_HASH];
static uint16_t s_ohead[VPART_MAX][VFS_LOCK_OHASH], s_ghead[VPART_MAX][VFS_LOCK_OHASH];
static uint64_t s_used[VFS_LOCKS / 64u];   /* 使っている印(kpool。release_if がこれだけを辿る)*/
static uint64_t s_lown[VFS_LOCKS];         /* 持ち主の影(release_if が本体に触らずに pred を呼ぶ)*/
static uint16_t s_lgrp[VFS_LOCKS];         /* 組の番号 + 1 の影(0 = 使っていない)。ほかの区画の項目を、中身を読まずに飛ばす */
/* 持ち主・持ち主の組の桶ごとのロックの数(全部の区画の合計)。0 なら、区画を回らずに「無い」と答える */
static uint32_t s_ocnt[VFS_LOCK_OHASH], s_gcnt[VFS_LOCK_OHASH];
static kcnt_t   s_cnt;
static int      s_inited;
#define s_inited VU_ST(s_inited)
_Static_assert(VFS_LOCKS % 64u == 0u && VFS_LOCKS < 0xFFFFu && VPART_GROUPS < 0xFFFFu, "番号 + 1 が 16 ビットに入ること");
static void   (*s_notify)(const vfs_lkey_t *k);
static void   (*s_release_hook)(const vfs_lkey_t *k, uint64_t owner, uint64_t start, uint64_t end);
/* 外れた・弱まった: 自分の口へ。自分が所有者のファイルなら相方へも(相方の客の待つロックの見直し。段階 13.3)*/
static void notify(const vfs_lkey_t *k)
{
    if (s_notify) s_notify(k);
    vfs_fwd_lock_changed(k->fsid, k->ino);
}

static void lock_move(uint32_t kind, uint32_t g, uint32_t from, uint32_t to);
static void init(void)
{
    if (s_inited) return;
    (void)vpart_on_move(lock_move);
    s_inited = 1;   /* 表は 0 で埋まっている(起動の時、プロトコルのコアの停止の後、vfs_lock_clear の後)*/
}

static uint32_t hash(const vfs_lkey_t *k)
{
    uint64_t h = k->ino * 0x9E3779B97F4A7C15ull ^ k->fsid;
    return (uint32_t)(h >> 40) % VFS_LOCK_HASH;
}
static uint32_t ohash(uint64_t owner) { return (uint32_t)((owner * 0x9E3779B97F4A7C15ull) >> 52) % VFS_LOCK_OHASH; }
static uint32_t ghash(uint64_t owner) { return ohash(owner >> 32); }

static int key_eq(const vfs_lkey_t *a, const vfs_lkey_t *b) { return a->fsid == b->fsid && a->ino == b->ino; }
static int overlap(uint64_t s1, uint64_t e1, uint64_t s2, uint64_t e2) { return s1 <= e2 && s2 <= e1; }
/* [s1,e1] と [s2,e2] が重なるか接する */
static int touch(uint64_t s1, uint64_t e1, uint64_t s2, uint64_t e2)
{
    if (overlap(s1, e1, s2, e2)) return 1;
    if (e1 != VFS_LEND && e1 + 1u == s2) return 1;
    if (e2 != VFS_LEND && e2 + 1u == s1) return 1;
    return 0;
}

/* 項目の鎖の頭(区画 p)*/
typedef struct { uint16_t *f, *o, *g; } heads_t;
static heads_t heads_of(uint32_t p, const lk_t *l)
{
    const heads_t h = { &s_head[p][hash(&l->key)], &s_ohead[p][ohash(l->owner)], &s_ghead[p][ghash(l->owner)] };
    return h;
}

/* 3 本の鎖の頭に入れる */
static void link_all(uint32_t p, uint32_t i)
{
    lk_t *l = &s_lk[i];
    const heads_t h = heads_of(p, l);
    const uint16_t me = (uint16_t)(i + 1u);
    l->prev = 0; l->next = *h.f; if (*h.f) s_lk[*h.f - 1u].prev = me; *h.f = me;
    l->oprev = 0; l->onext = *h.o; if (*h.o) s_lk[*h.o - 1u].oprev = me; *h.o = me;
    l->gprev = 0; l->gnext = *h.g; if (*h.g) s_lk[*h.g - 1u].gprev = me; *h.g = me;
}

/* 3 本の鎖から外す */
static void unlink_all(uint32_t p, uint32_t i)
{
    lk_t *l = &s_lk[i];
    const heads_t h = heads_of(p, l);
    if (l->prev) s_lk[l->prev - 1u].next = l->next; else *h.f = l->next;
    if (l->next) s_lk[l->next - 1u].prev = l->prev;
    if (l->oprev) s_lk[l->oprev - 1u].onext = l->onext; else *h.o = l->onext;
    if (l->onext) s_lk[l->onext - 1u].oprev = l->oprev;
    if (l->gprev) s_lk[l->gprev - 1u].gnext = l->gnext; else *h.g = l->gnext;
    if (l->gnext) s_lk[l->gnext - 1u].gprev = l->gprev;
}

/* 組 g を区画 from から to へ渡す(vfs_part.h)。鎖の中の順は変わるが、1 つのファイルのロックの集まりは同じ */
static void lock_move(uint32_t kind, uint32_t g, uint32_t from, uint32_t to)
{
    if (kind != VPART_FILE || !s_inited) return;
    for (uint32_t w = 0; w < VFS_LOCKS / 64u; w++)
        for (uint64_t m = s_used[w]; m; m &= m - 1u) {
            const uint32_t i = w * 64u + (uint32_t)__builtin_ctzll(m);
            if (s_lgrp[i] == g + 1u) { unlink_all(from, i); link_all(to, i); }
        }
}

/* 枠を先に取っておく(操作の途中で足りなくならないように)*/
static uint32_t take(uint32_t p) { return kpool_take(s_used, VFS_LOCKS, vpart_from(p, VFS_LOCKS / 64u)); }
static void     untake(uint32_t i) { if (i != NONE) kpool_put(s_used, i); }

static void insert(uint32_t p, uint32_t i, const vfs_lkey_t *k, uint64_t owner, uint32_t type, uint64_t start, uint64_t end)
{
    lk_t *l = &s_lk[i];
    l->in_use = 1;
    l->key = *k; l->owner = owner; l->type = (uint8_t)type; l->start = start; l->end = end;
    s_lown[i] = owner;
    link_all(p, i);
    __atomic_fetch_add(&s_ocnt[ohash(owner)], 1u, __ATOMIC_RELAXED);
    __atomic_fetch_add(&s_gcnt[ghash(owner)], 1u, __ATOMIC_RELAXED);
    kcnt_add(s_cnt, p, 1);
    __atomic_store_n(&s_lgrp[i], (uint16_t)(vpart_kgrp(k) + 1u), __ATOMIC_RELEASE);   /* 中身を書いた後に */
}

/* 鎖から外して空きへ返す */
static void unlink_i(uint32_t p, uint32_t i)
{
    lk_t *l = &s_lk[i];
    unlink_all(p, i);
    __atomic_fetch_sub(&s_ocnt[ohash(l->owner)], 1u, __ATOMIC_RELAXED);
    __atomic_fetch_sub(&s_gcnt[ghash(l->owner)], 1u, __ATOMIC_RELAXED);
    kcnt_add(s_cnt, p, -1);
    l->in_use = 0;
    __atomic_store_n(&s_lgrp[i], 0, __ATOMIC_RELAXED);
    kpool_put(s_used, i);
}

/* ファイル k の鎖を順に。c = 番号 + 1 */
#define FILE_EACH(c, p, k) for (uint32_t c = s_head[p][hash(k)]; c; c = s_lk[c - 1u].next)

static int conflict(const vfs_lkey_t *k, uint64_t owner, uint32_t type, uint64_t start, uint64_t end, vfs_lconf_t *conf)
{
    FILE_EACH(c, vpart_file(k), k) {
        const lk_t *l = &s_lk[c - 1u];
        if (!key_eq(&l->key, k) || l->owner == owner || !overlap(l->start, l->end, start, end)) continue;
        if (type != VFS_LK_WRITE && l->type != VFS_LK_WRITE) continue;
        if (conf) { conf->owner = l->owner; conf->type = l->type; conf->start = l->start; conf->end = l->end; }
        return 1;
    }
    return 0;
}

int vfs_lock_test(const vfs_lkey_t *k, uint64_t owner, uint32_t type, uint64_t start, uint64_t end, vfs_lconf_t *conf)
{
    init();
    if (start > end) return 0;
    const uint32_t lp = vpart_flock(k);
    const int r = conflict(k, owner, type, start, end, conf);
    vpart_funlock(lp);
    return r;
}

/* 持ち主のロックから [s, e] を削る。消した / 削った / 割ったら *changed。type_skip の種類は触らない(0 = 全部)*/
/* *spare = 割れたときに使う枠(使ったら NONE にする)*/
static void carve(uint32_t p, const vfs_lkey_t *k, uint64_t owner, uint64_t s, uint64_t e, uint32_t type_skip, uint32_t *spare,
                  int *changed, int *weakened)
{
    uint32_t c = s_head[p][hash(k)];
    while (c) {
        lk_t *l = &s_lk[c - 1u];
        const uint32_t nx = l->next;
        if (!key_eq(&l->key, k) || l->owner != owner || !overlap(l->start, l->end, s, e) ||
            (type_skip && l->type == type_skip)) {
            c = nx;
            continue;
        }
        *changed = 1;
        if (l->type == VFS_LK_WRITE) *weakened = 1;
        if (l->start < s && l->end > e) {          /* 真ん中を抜く: 後ろ半分を足す */
            const uint64_t oe = l->end;
            l->end = s - 1u;
            insert(p, *spare, k, owner, l->type, e + 1u, oe);
            *spare = NONE;   /* 割れるのは高々 1 つ(自分のロックは重ならない)。 足したものは頭に入るので、この先の走査には出てこない */
        } else if (l->start < s) {
            l->end = s - 1u;
        } else if (l->end > e) {
            l->start = e + 1u;
        } else {
            unlink_i(p, c - 1u);
        }
        c = nx;
    }
}

static int lock_set(const vfs_lkey_t *k, uint64_t owner, uint32_t type, uint64_t start, uint64_t end, vfs_lconf_t *conf)
{
    if (start > end || (type != VFS_LK_READ && type != VFS_LK_WRITE)) return 1;
    if (conflict(k, owner, type, start, end, conf)) return 1;
    const uint32_t p = vpart_file(k);
    const uint32_t me = take(p);   /* 新しい 1 つと、割れたときの 1 つ */
    uint32_t spare = me != NONE ? take(p) : NONE;
    if (spare == NONE) { untake(me); return -1; }
    /* 同じ種類で重なる / 接するものをまとめる */
    uint64_t ns = start, ne = end;
    uint32_t c = s_head[p][hash(k)];
    while (c) {
        lk_t *l = &s_lk[c - 1u];
        const uint32_t nx = l->next;
        if (key_eq(&l->key, k) && l->owner == owner && l->type == type && touch(l->start, l->end, start, end)) {
            if (l->start < ns) ns = l->start;
            if (l->end > ne) ne = l->end;
            unlink_i(p, c - 1u);
        }
        c = nx;
    }
    /* 違う種類の自分のロックから [start, end] を削る(書き -> 読みの置き換えは弱めること)*/
    int changed = 0, weakened = 0;
    carve(p, k, owner, start, end, type, &spare, &changed, &weakened);
    insert(p, me, k, owner, type, ns, ne);
    untake(spare);
    if (weakened) notify(k);
    return 0;
}

int vfs_lock_set(const vfs_lkey_t *k, uint64_t owner, uint32_t type, uint64_t start, uint64_t end, vfs_lconf_t *conf)
{
    init();
    const uint32_t lp = vpart_flock(k);
    const int r = lock_set(k, owner, type, start, end, conf);
    vpart_funlock(lp);
    return r;
}

static int lock_unlock(const vfs_lkey_t *k, uint64_t owner, uint64_t start, uint64_t end)
{
    if (start > end) return 0;
    /* 割れるのは高々 1 つ(自分のロックは重ならない)*/
    const uint32_t p = vpart_file(k);
    int need = 0;
    FILE_EACH(c, p, k) {
        const lk_t *l = &s_lk[c - 1u];
        if (key_eq(&l->key, k) && l->owner == owner && l->start < start && l->end > end) need = 1;
    }
    uint32_t spare = need ? take(p) : NONE;
    if (need && spare == NONE) return -1;
    int changed = 0, weakened = 0;
    carve(p, k, owner, start, end, 0, &spare, &changed, &weakened);
    untake(spare);
    if (changed) notify(k);
    return 0;
}

int vfs_lock_unlock(const vfs_lkey_t *k, uint64_t owner, uint64_t start, uint64_t end)
{
    init();
    const uint32_t lp = vpart_flock(k);
    const int r = lock_unlock(k, owner, start, end);
    vpart_funlock(lp);
    return r;
}

/* 使っている印を番号の順に辿り、持ち主の影で pred を呼ぶ(当たったものだけ本体に触る)。外すのは辿っている語の
 * 写しから次を選ぶので、外しても辿り方は崩れない。notify の中で同じ表を触らない約束(vfs_lock.h)は前のまま */
uint32_t vfs_lock_release_part(uint32_t part, int (*pred)(uint64_t owner, void *arg), void *arg)
{
    init();
    uint32_t n = 0;
    for (uint32_t w = 0; w < VFS_LOCKS / 64u; w++) {
        uint64_t m = __atomic_load_n(&s_used[w], __ATOMIC_RELAXED);
        while (m != 0u) {
            const uint32_t i = w * 64u + (uint32_t)__builtin_ctzll(m);
            m &= m - 1u;
            const uint32_t g = __atomic_load_n(&s_lgrp[i], __ATOMIC_ACQUIRE);
            if (g == 0) continue;   /* 取っただけで、まだ書いていない */
            const uint32_t p = vpart_own(VPART_FILE, g - 1u);
            if (part != VPART_MAX && p != part) continue;
            if (!pred(__atomic_load_n(&s_lown[i], __ATOMIC_RELAXED), arg)) continue;
            vpart_lock(VPART_FILE, p);
            /* 取っている間に外れた・使い回されたかもしれない: 取ってから見直す(組が同じなら区画も同じ)*/
            if (__atomic_load_n(&s_lgrp[i], __ATOMIC_ACQUIRE) == g && pred(s_lown[i], arg)) {
                const vfs_lkey_t k = s_lk[i].key;
                if (s_release_hook) s_release_hook(&k, s_lk[i].owner, s_lk[i].start, s_lk[i].end);
                unlink_i(p, i);
                n++;
                notify(&k);
            }
            vpart_unlock(VPART_FILE, p);
        }
    }
    return n;
}
uint32_t vfs_lock_release_if(int (*pred)(uint64_t owner, void *arg), void *arg) { return vfs_lock_release_part(VPART_MAX, pred, arg); }

void vfs_lock_clear(void)
{
    init();
    vsec_excl_begin();
    for (uint32_t p = 0; p < vpart_n(); p++) {
        kmemset(s_head[p], 0, sizeof(s_head[p]));
        kmemset(s_ohead[p], 0, sizeof(s_ohead[p]));
        kmemset(s_ghead[p], 0, sizeof(s_ghead[p]));
    }
    kmemset(s_used, 0, sizeof(s_used));
    kmemset(s_lgrp, 0, sizeof(s_lgrp));
    kmemset(s_ocnt, 0, sizeof(s_ocnt));
    kmemset(s_gcnt, 0, sizeof(s_gcnt));
    kmemset(s_cnt, 0, sizeof(s_cnt));
    vsec_excl_end();
}

uint32_t vfs_lock_count(void) { return kcnt_sum(s_cnt); }

int vfs_lock_held(const vfs_lkey_t *k, uint64_t owner, uint64_t start, uint64_t end, uint32_t type)
{
    init();
    const uint32_t p = vpart_flock(k);
    int r = 0;
    FILE_EACH(c, p, k) {
        const lk_t *l = &s_lk[c - 1u];
        if (key_eq(&l->key, k) && l->owner == owner && l->start <= start && l->end >= end && (type == 0 || l->type == type)) { r = 1; break; }
    }
    vpart_funlock(p);
    return r;
}

int vfs_lock_owner_has(const vfs_lkey_t *k, uint64_t owner)
{
    init();
    const uint32_t p = vpart_flock(k);
    int r = 0;
    FILE_EACH(c, p, k)
        if (key_eq(&s_lk[c - 1u].key, k) && s_lk[c - 1u].owner == owner) { r = 1; break; }
    vpart_funlock(p);
    return r;
}

int vfs_lock_owner_any(uint64_t owner)
{
    init();
    if (__atomic_load_n(&s_ocnt[ohash(owner)], __ATOMIC_RELAXED) == 0) return 0;
    int r = 0;
    for (uint32_t p = 0; p < vpart_n() && !r; p++) {
        if (__atomic_load_n(&s_ohead[p][ohash(owner)], __ATOMIC_RELAXED) == 0) continue;
        vpart_lock(VPART_FILE, p);
        for (uint32_t c = s_ohead[p][ohash(owner)]; c && !r; c = s_lk[c - 1u].onext) r = s_lk[c - 1u].owner == owner;
        vpart_unlock(VPART_FILE, p);
    }
    return r;
}

int vfs_lock_group_any(uint64_t owner)
{
    init();
    const uint64_t g = owner >> 32;
    if (__atomic_load_n(&s_gcnt[ghash(owner)], __ATOMIC_RELAXED) == 0) return 0;
    int r = 0;
    for (uint32_t p = 0; p < vpart_n() && !r; p++) {
        if (__atomic_load_n(&s_ghead[p][ghash(owner)], __ATOMIC_RELAXED) == 0) continue;
        vpart_lock(VPART_FILE, p);
        for (uint32_t c = s_ghead[p][ghash(owner)]; c && !r; c = s_lk[c - 1u].gnext) r = (s_lk[c - 1u].owner >> 32) == g;
        vpart_unlock(VPART_FILE, p);
    }
    return r;
}

void vfs_lock_set_notify(void (*fn)(const vfs_lkey_t *k)) { s_notify = fn; }

/* ---- 段階 13.3 ---- */
void vfs_lock_set_release_hook(void (*fn)(const vfs_lkey_t *k, uint64_t owner, uint64_t start, uint64_t end)) { s_release_hook = fn; }
void vfs_lock_notify_local(const vfs_lkey_t *k) { if (s_notify) s_notify(k); }
int  vfs_lock_remote(const vfs_lkey_t *k) { return vfs_fwd_fsid_fs(k->fsid) >= 0; }

int vfs_lock_unlock_any(const vfs_lkey_t *k, uint64_t owner, uint64_t start, uint64_t end)
{
    const int r = vfs_lock_unlock(k, owner, start, end);
    if (vfs_lock_remote(k)) vfs_fwd_lock_unlock_send(k->fsid, k->ino, owner, start, end);
    return r;
}

int vfs_lock_submit(vfs_op_t *op)
{
    const int fs = vfs_fwd_fsid_fs(op->fh.fsid);
    return fs < 0 ? -VFS_EINVAL : vfs_submit((vfs_fs_t)fs, op);
}

void vfs_lock_exec(vfs_op_t *op)
{
    const vfs_lkey_t k = { op->fh.fsid, op->fh.ino };
    vfs_lconf_t c;
    kmemset(&c, 0, sizeof(c));
    int r;
    switch (op->type) {
    case VFS_OP_LOCK: r = vfs_lock_set(&k, op->lk_owner, op->lk_type, op->off, op->len, &c); break;
    case VFS_OP_LOCKT: r = vfs_lock_test(&k, op->lk_owner, op->lk_type, op->off, op->len, &c); break;
    case VFS_OP_LOCKU: r = vfs_lock_unlock(&k, op->lk_owner, op->off, op->len); break;
    default: op->status = VFS_EINVAL; return;
    }
    op->status = r == 0 ? VFS_OK : r > 0 ? VFS_EAGAIN : VFS_ENOLCK;
    op->lkc_owner = c.owner;
    op->lkc_type = c.type;
    op->lkc_start = c.start;
    op->lkc_end = c.end;
}

static uint64_t s_grace_end_us;
#define s_grace_end_us VU_ST(s_grace_end_us)
void vfs_lock_grace_begin(uint64_t now_us, uint32_t sec)
{
    const uint64_t end = now_us + (uint64_t)sec * 1000000ull;
    if (end > s_grace_end_us) s_grace_end_us = end;   /* 両方が始めたら長いほう */
}
int vfs_lock_in_grace(uint64_t now_us) { return s_grace_end_us != 0 && now_us < s_grace_end_us; }
void vfs_lock_grace_end(void) { s_grace_end_us = 0; }

/* 表示と自己試験だけが使う(全部を回る。要求の途中から呼ばない)*/
void vfs_lock_foreach(int (*fn)(const vfs_lkey_t *k, const vfs_lconf_t *l, void *arg), void *arg)
{
    init();
    for (uint32_t i = 0; i < VFS_LOCKS; i++) {
        if (s_lgrp[i] == 0) continue;
        const lk_t *l = &s_lk[i];
        const vfs_lconf_t c = { l->owner, l->type, l->start, l->end };
        if (fn(&l->key, &c, arg)) return;
    }
}

/* ---- プロトコルのコアの停止の間、相方の客のロックをよけておく(段階 29.6b)---- */
static struct { vfs_lkey_t key; uint64_t owner, start, end; uint32_t type; } s_keep[VFS_LOCKS] VFS_KEEP;
static uint32_t s_nkeep VFS_KEEP, s_nkeep_own VFS_KEEP;
uint32_t vfs_lock_keep_own(void) { return s_nkeep_own; }
int vfs_lock_keep_save(uint32_t *pos)
{
    if (*pos == 0u) s_nkeep = s_nkeep_own = 0;
    for (uint32_t n = 0; n < 8u && *pos < VFS_LOCKS / 64u; n++, (*pos)++)
        for (uint64_t m = s_used[*pos]; m; m &= m - 1u) {
            const uint32_t i = *pos * 64u + (uint32_t)__builtin_ctzll(m);
            const lk_t *const l = &s_lk[i];
            if (!l->in_use) continue;
            if (!(l->owner & VFS_LOWN_PEER)) { s_nkeep_own++; continue; }
            s_keep[s_nkeep].key = l->key;
            s_keep[s_nkeep].owner = l->owner;
            s_keep[s_nkeep].start = l->start;
            s_keep[s_nkeep].end = l->end;
            s_keep[s_nkeep++].type = l->type;
        }
    return *pos >= VFS_LOCKS / 64u;
}
int vfs_lock_keep_back(uint32_t *pos)
{
    for (uint32_t n = 0; n < 32u && *pos < s_nkeep; n++, (*pos)++)
        (void)vfs_lock_set(&s_keep[*pos].key, s_keep[*pos].owner, s_keep[*pos].type, s_keep[*pos].start, s_keep[*pos].end, NULL);
    return *pos >= s_nkeep;
}
