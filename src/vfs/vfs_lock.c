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
 * ===============================================================*/
#include "vfs.h"
#include "vfs_fwd.h"
#include "vfs_lock.h"

void (*vfs_stall_hook)(void);   /* vfs.h */
#include "klib.h"

#define NIL 0xFFFFFFFFu
#define VFS_LOCK_OHASH 4096u   /* 持ち主・持ち主の組の桶 */

typedef struct {
    uint8_t    in_use;
    uint8_t    type;
    uint16_t   rsv;
    uint32_t   next, prev;    /* ファイルの鎖(NIL = 終わり)*/
    uint32_t   onext, oprev;  /* 持ち主の鎖 */
    uint32_t   gnext, gprev;  /* 持ち主の組の鎖 */
    vfs_lkey_t key;
    uint64_t   owner;
    uint64_t   start, end;
} lk_t;

static lk_t     s_lk[VFS_LOCKS];
static uint32_t s_head[VFS_LOCK_HASH];
static uint32_t s_ohead[VFS_LOCK_OHASH], s_ghead[VFS_LOCK_OHASH];
static uint64_t s_used[VFS_LOCKS / 64u];   /* 使っている印(release_if がこれだけを辿る)*/
static uint64_t s_lown[VFS_LOCKS];         /* 持ち主の影(release_if が本体に触らずに pred を呼ぶ)*/
static uint32_t s_free_head = NIL, s_nfree;
static int      s_inited;
static void   (*s_notify)(const vfs_lkey_t *k);
static void   (*s_release_hook)(const vfs_lkey_t *k, uint64_t owner, uint64_t start, uint64_t end);
/* 外れた・弱まった: 自分の口へ。自分が所有者のファイルなら相方へも(相方の客の待つロックの見直し。段階 13.3)*/
static void notify(const vfs_lkey_t *k)
{
    if (s_notify) s_notify(k);
    vfs_fwd_lock_changed(k->fsid, k->ino);
}

static void init(void)
{
    if (s_inited) return;
    for (uint32_t i = 0; i < VFS_LOCK_HASH; i++) s_head[i] = NIL;
    for (uint32_t i = 0; i < VFS_LOCK_OHASH; i++) { s_ohead[i] = NIL; s_ghead[i] = NIL; }
    kmemset(s_used, 0, sizeof(s_used));
    s_free_head = NIL;
    for (uint32_t i = VFS_LOCKS; i-- > 0;) { s_lk[i].in_use = 0; s_lk[i].next = s_free_head; s_free_head = i; }
    s_nfree = VFS_LOCKS;
    s_inited = 1;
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

static uint32_t take(void)
{
    const uint32_t i = s_free_head;
    if (i == NIL) return NIL;
    s_free_head = s_lk[i].next;
    s_nfree--;
    s_lk[i].in_use = 1;
    s_used[i >> 6] |= 1ull << (i & 63u);
    return i;
}

/* 3 本の鎖の頭に入れる */
static void link_all(uint32_t i)
{
    lk_t *l = &s_lk[i];
    uint32_t *hd = &s_head[hash(&l->key)];
    l->prev = NIL; l->next = *hd; if (*hd != NIL) s_lk[*hd].prev = i; *hd = i;
    hd = &s_ohead[ohash(l->owner)];
    l->oprev = NIL; l->onext = *hd; if (*hd != NIL) s_lk[*hd].oprev = i; *hd = i;
    hd = &s_ghead[ghash(l->owner)];
    l->gprev = NIL; l->gnext = *hd; if (*hd != NIL) s_lk[*hd].gprev = i; *hd = i;
}

static void insert(const vfs_lkey_t *k, uint64_t owner, uint32_t type, uint64_t start, uint64_t end)
{
    const uint32_t i = take();   /* 呼ぶ前に空きを数えてある */
    lk_t *l = &s_lk[i];
    l->key = *k; l->owner = owner; l->type = (uint8_t)type; l->start = start; l->end = end;
    s_lown[i] = owner;
    link_all(i);
}

/* 3 本の鎖から外して空きへ返す */
static void unlink_i(uint32_t i)
{
    lk_t *l = &s_lk[i];
    if (l->prev != NIL) s_lk[l->prev].next = l->next; else s_head[hash(&l->key)] = l->next;
    if (l->next != NIL) s_lk[l->next].prev = l->prev;
    if (l->oprev != NIL) s_lk[l->oprev].onext = l->onext; else s_ohead[ohash(l->owner)] = l->onext;
    if (l->onext != NIL) s_lk[l->onext].oprev = l->oprev;
    if (l->gprev != NIL) s_lk[l->gprev].gnext = l->gnext; else s_ghead[ghash(l->owner)] = l->gnext;
    if (l->gnext != NIL) s_lk[l->gnext].gprev = l->gprev;
    l->in_use = 0;
    s_used[i >> 6] &= ~(1ull << (i & 63u));
    l->next = s_free_head;
    s_free_head = i;
    s_nfree++;
}

static int conflict(const vfs_lkey_t *k, uint64_t owner, uint32_t type, uint64_t start, uint64_t end, vfs_lconf_t *conf)
{
    for (uint32_t i = s_head[hash(k)]; i != NIL; i = s_lk[i].next) {
        const lk_t *l = &s_lk[i];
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
    return conflict(k, owner, type, start, end, conf);
}

/* 持ち主のロックから [s, e] を削る。消した / 削った / 割ったら *changed。type_skip の種類は触らない(0 = 全部)*/
static void carve(const vfs_lkey_t *k, uint64_t owner, uint64_t s, uint64_t e, uint32_t type_skip, int *changed,
                  int *weakened)
{
    uint32_t i = s_head[hash(k)];
    while (i != NIL) {
        lk_t *l = &s_lk[i];
        const uint32_t nx = l->next;
        if (!key_eq(&l->key, k) || l->owner != owner || !overlap(l->start, l->end, s, e) ||
            (type_skip && l->type == type_skip)) {
            i = nx;
            continue;
        }
        *changed = 1;
        if (l->type == VFS_LK_WRITE) *weakened = 1;
        if (l->start < s && l->end > e) {          /* 真ん中を抜く: 後ろ半分を足す */
            const uint64_t oe = l->end;
            l->end = s - 1u;
            insert(k, owner, l->type, e + 1u, oe);   /* 頭に入るので、この先の走査には出てこない */
        } else if (l->start < s) {
            l->end = s - 1u;
        } else if (l->end > e) {
            l->start = e + 1u;
        } else {
            unlink_i(i);
        }
        i = nx;
    }
}

int vfs_lock_set(const vfs_lkey_t *k, uint64_t owner, uint32_t type, uint64_t start, uint64_t end, vfs_lconf_t *conf)
{
    init();
    if (start > end || (type != VFS_LK_READ && type != VFS_LK_WRITE)) return 1;
    if (conflict(k, owner, type, start, end, conf)) return 1;
    if (s_nfree < 2u) return -1;   /* 割る 1 つ + 新しい 1 つ */
    /* 同じ種類で重なる / 接するものをまとめる */
    uint64_t ns = start, ne = end;
    uint32_t i = s_head[hash(k)];
    while (i != NIL) {
        lk_t *l = &s_lk[i];
        const uint32_t nx = l->next;
        if (key_eq(&l->key, k) && l->owner == owner && l->type == type && touch(l->start, l->end, start, end)) {
            if (l->start < ns) ns = l->start;
            if (l->end > ne) ne = l->end;
            unlink_i(i);
        }
        i = nx;
    }
    /* 違う種類の自分のロックから [start, end] を削る(書き -> 読みの置き換えは弱めること)*/
    int changed = 0, weakened = 0;
    carve(k, owner, start, end, type, &changed, &weakened);
    insert(k, owner, type, ns, ne);
    if (weakened) notify(k);
    return 0;
}

int vfs_lock_unlock(const vfs_lkey_t *k, uint64_t owner, uint64_t start, uint64_t end)
{
    init();
    if (start > end) return 0;
    /* 割れるのは高々 1 つ(自分のロックは重ならない)*/
    int need = 0;
    for (uint32_t i = s_head[hash(k)]; i != NIL; i = s_lk[i].next) {
        const lk_t *l = &s_lk[i];
        if (key_eq(&l->key, k) && l->owner == owner && l->start < start && l->end > end) need = 1;
    }
    if (need && s_nfree < 1u) return -1;
    int changed = 0, weakened = 0;
    carve(k, owner, start, end, 0, &changed, &weakened);
    if (changed) notify(k);
    return 0;
}

/* 使っている印を番号の順に辿り、持ち主の影で pred を呼ぶ(当たったものだけ本体に触る)。外すのは辿っている語の
 * 写しから次を選ぶので、外しても辿り方は崩れない。notify の中で同じ表を触らない約束(vfs_lock.h)は前のまま */
uint32_t vfs_lock_release_if(int (*pred)(uint64_t owner, void *arg), void *arg)
{
    init();
    uint32_t n = 0;
    for (uint32_t w = 0; w < VFS_LOCKS / 64u; w++) {
        uint64_t m = s_used[w];
        while (m != 0u) {
            const uint32_t i = w * 64u + (uint32_t)__builtin_ctzll(m);
            m &= m - 1u;
            if (!pred(s_lown[i], arg)) continue;
            const vfs_lkey_t k = s_lk[i].key;
            if (s_release_hook) s_release_hook(&k, s_lk[i].owner, s_lk[i].start, s_lk[i].end);
            unlink_i(i);
            n++;
            notify(&k);
        }
    }
    return n;
}

void vfs_lock_clear(void)
{
    s_inited = 0;
    init();
}

uint32_t vfs_lock_count(void) { init(); return VFS_LOCKS - s_nfree; }

int vfs_lock_held(const vfs_lkey_t *k, uint64_t owner, uint64_t start, uint64_t end, uint32_t type)
{
    init();
    for (uint32_t i = s_head[hash(k)]; i != NIL; i = s_lk[i].next) {
        const lk_t *l = &s_lk[i];
        if (key_eq(&l->key, k) && l->owner == owner && l->start <= start && l->end >= end && (type == 0 || l->type == type))
            return 1;
    }
    return 0;
}

int vfs_lock_owner_has(const vfs_lkey_t *k, uint64_t owner)
{
    init();
    for (uint32_t i = s_head[hash(k)]; i != NIL; i = s_lk[i].next)
        if (key_eq(&s_lk[i].key, k) && s_lk[i].owner == owner) return 1;
    return 0;
}

int vfs_lock_owner_any(uint64_t owner)
{
    init();
    for (uint32_t i = s_ohead[ohash(owner)]; i != NIL; i = s_lk[i].onext) if (s_lk[i].owner == owner) return 1;
    return 0;
}

int vfs_lock_group_any(uint64_t owner)
{
    init();
    const uint64_t g = owner >> 32;
    for (uint32_t i = s_ghead[ghash(owner)]; i != NIL; i = s_lk[i].gnext) if ((s_lk[i].owner >> 32) == g) return 1;
    return 0;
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
    for (uint32_t h = 0; h < VFS_LOCK_HASH; h++) {
        for (uint32_t i = s_head[h]; i != NIL; i = s_lk[i].next) {
            const lk_t *l = &s_lk[i];
            const vfs_lconf_t c = { l->owner, l->type, l->start, l->end };
            if (fn(&l->key, &c, arg)) return;
        }
    }
}
