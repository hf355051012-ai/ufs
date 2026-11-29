/*=================================================================
 * バイト範囲のロック。説明は vfs_lock.h。
 *
 * 表: VFS_LOCKS 個の項目を (fsid, ino) のハッシュの鎖でつなぐ。1 つのファイルの鎖だけを見るので、操作の手間は
 * そのファイルのロックの数に比例する(1 step 50 us の中で済む数を前提にする)。
 * ===============================================================*/
#include "vfs_lock.h"
#include "klib.h"

typedef struct {
    uint8_t    in_use;
    uint8_t    type;
    uint16_t   rsv;
    uint32_t   next;          /* 鎖の次(NIL = 終わり)*/
    vfs_lkey_t key;
    uint64_t   owner;
    uint64_t   start, end;
} lk_t;

#define NIL 0xFFFFFFFFu
static lk_t     s_lk[VFS_LOCKS];
static uint32_t s_head[VFS_LOCK_HASH];
static uint32_t s_free_head = NIL, s_nfree;
static int      s_inited;
static void   (*s_notify)(const vfs_lkey_t *k);

static void init(void)
{
    if (s_inited) return;
    for (uint32_t i = 0; i < VFS_LOCK_HASH; i++) s_head[i] = NIL;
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
    return i;
}

static void insert(const vfs_lkey_t *k, uint64_t owner, uint32_t type, uint64_t start, uint64_t end)
{
    const uint32_t i = take();   /* 呼ぶ前に空きを数えてある */
    lk_t *l = &s_lk[i];
    l->key = *k; l->owner = owner; l->type = (uint8_t)type; l->start = start; l->end = end;
    const uint32_t h = hash(k);
    l->next = s_head[h];
    s_head[h] = i;
}

/* 鎖から外して空きへ返す。*pp は外す項目を指す場所 */
static void unlink_at(uint32_t *pp)
{
    const uint32_t i = *pp;
    *pp = s_lk[i].next;
    s_lk[i].in_use = 0;
    s_lk[i].next = s_free_head;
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
    const uint32_t h = hash(k);
    uint32_t *pp = &s_head[h];
    while (*pp != NIL) {
        lk_t *l = &s_lk[*pp];
        if (!key_eq(&l->key, k) || l->owner != owner || !overlap(l->start, l->end, s, e) ||
            (type_skip && l->type == type_skip)) {
            pp = &l->next;
            continue;
        }
        *changed = 1;
        if (l->type == VFS_LK_WRITE) *weakened = 1;
        if (l->start < s && l->end > e) {          /* 真ん中を抜く: 後ろ半分を足す */
            const uint64_t oe = l->end;
            l->end = s - 1u;
            insert(k, owner, l->type, e + 1u, oe);   /* 頭に入るので、この先の走査には出てこない */
            pp = &l->next;
        } else if (l->start < s) {
            l->end = s - 1u;
            pp = &l->next;
        } else if (l->end > e) {
            l->start = e + 1u;
            pp = &l->next;
        } else {
            unlink_at(pp);
        }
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
    const uint32_t h = hash(k);
    uint32_t *pp = &s_head[h];
    while (*pp != NIL) {
        lk_t *l = &s_lk[*pp];
        if (key_eq(&l->key, k) && l->owner == owner && l->type == type && touch(l->start, l->end, start, end)) {
            if (l->start < ns) ns = l->start;
            if (l->end > ne) ne = l->end;
            unlink_at(pp);
            continue;
        }
        pp = &l->next;
    }
    /* 違う種類の自分のロックから [start, end] を削る(書き -> 読みの置き換えは弱めること)*/
    int changed = 0, weakened = 0;
    carve(k, owner, start, end, type, &changed, &weakened);
    insert(k, owner, type, ns, ne);
    if (weakened && s_notify) s_notify(k);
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
    if (changed && s_notify) s_notify(k);
    return 0;
}

uint32_t vfs_lock_release_if(int (*pred)(uint64_t owner, void *arg), void *arg)
{
    init();
    uint32_t n = 0;
    for (uint32_t h = 0; h < VFS_LOCK_HASH; h++) {
        uint32_t *pp = &s_head[h];
        while (*pp != NIL) {
            lk_t *l = &s_lk[*pp];
            if (pred(l->owner, arg)) {
                const vfs_lkey_t k = l->key;
                unlink_at(pp);
                n++;
                if (s_notify) s_notify(&k);
                continue;
            }
            pp = &l->next;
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
    for (uint32_t i = 0; i < VFS_LOCKS; i++) if (s_lk[i].in_use && s_lk[i].owner == owner) return 1;
    return 0;
}

void vfs_lock_set_notify(void (*fn)(const vfs_lkey_t *k)) { s_notify = fn; }

static uint64_t s_grace_end_us;
void vfs_lock_grace_begin(uint64_t now_us, uint32_t sec)
{
    const uint64_t end = now_us + (uint64_t)sec * 1000000ull;
    if (end > s_grace_end_us) s_grace_end_us = end;   /* 両方が始めたら長いほう */
}
int vfs_lock_in_grace(uint64_t now_us) { return s_grace_end_us != 0 && now_us < s_grace_end_us; }
void vfs_lock_grace_end(void) { s_grace_end_us = 0; }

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
