/*=================================================================
 * 安定記憶(段階 6)。説明は vfs_stable.h。
 *
 * 写しの領域の中:
 *   [0, 4 KiB)            頭: 印 "UFST"、版、起動の回数
 *   [4 KiB, 4 KiB + 128 KiB)  NFSv4 の client の記録
 *   [132 KiB, 516 KiB)    NSM(状態番号と見張っている客)
 * 段階 10、PLAN.md 7.1 の区切り D: 1,024 台の客に合わせ、NSM の区画を 64 KiB から 384 KiB へ広げ(見張る客 1,088 件)、
 * NFSv4 の区画の 1 件を co_ownerid の要約に縮めた(1,088 件)。区画の並びと中身の形が変わったので版を 2 に進めた:
 * 版 1 の領域は「壊れていた / 無かった」と同じく作り直す(前の記録は読まない)。
 * 全体(516 KiB)はブロック側の写しの領域(模擬では 1 MiB。末尾の 64 バイトは blk_emul の自己試験が使う)に入る。
 * ===============================================================*/
#include "vfs_stable.h"
#include "klib.h"
#include "osal.h"
#include "timer.h"

#define ST_MAGIC   0x55465354u   /* "UFST" */
#define ST_VERSION 2u   /* 段階 10、PLAN.md 7.1 の区切り D で 1 から(NSM の区画を広げ、NFSv4 の記録の形を変えた)*/
#define ST_HDR     4096u

static const struct { uint32_t off, size; } s_area[VFS_ST_AREAS_] = {
    { ST_HDR, 128u * 1024u },
    { ST_HDR + 128u * 1024u, 384u * 1024u },
    { ST_HDR + 512u * 1024u, 64u * 1024u },   /* 段階 13.4: TCP の接続の記録(末尾に足したので版は変えない。前の領域では 0 = 無し)*/
};
#define ST_TOTAL (ST_HDR + 128u * 1024u + 384u * 1024u + 64u * 1024u)
_Static_assert(VFS_CONN_SLOTS * sizeof(vfs_conn_rec_t) <= 64u * 1024u, "接続の記録が区画に入ること");
_Static_assert(ST_TOTAL <= 1024u * 1024u - 64u, "写しの領域(模擬は 1 MiB、末尾 64 バイトは自己試験)に入ること");

typedef struct {
    uint32_t magic;
    uint32_t version;
    uint32_t boot;
    uint32_t rsv;
} st_hdr_t;

static const blk_ops_t *s_ops;
static uint8_t *s_base;
static int      s_dirty;
static uint32_t s_late;   /* 0 = 応答の前に確定する。ほか = 陰性対照: その秒数ごとにまとめて確定する */
static uint64_t s_last_fence;
static struct { uint64_t writes, bytes, fences, late_fences; } s_st;

static uint64_t s_dirty_t;   /* 確定待ちになった時刻(陰性対照の遅らせ方)*/

static void put(uint32_t off, uint32_t len)
{
    if (s_ops->ic_mirror_write(off, s_base + off, len) == BLK_OK) { s_st.writes++; s_st.bytes += len; }
    if (!s_dirty) s_dirty_t = timer_now();
    s_dirty = 1;
}

static void fence_now(void)
{
    s_ops->ic_fence();
    s_dirty = 0;
    s_st.fences++;
    s_last_fence = timer_now();
}

int vfs_stable_attach(const blk_ops_t *ops)
{
    if (s_base) return 1;
    if (ops == NULL || ops->ic_mirror_base == NULL) return -1;
    uint32_t size = 0;
    uint8_t *b = (uint8_t *)ops->ic_mirror_base(&size);
    if (b == NULL || size < ST_TOTAL) return -1;
    s_ops = ops;
    s_base = b;
    st_hdr_t *h = (st_hdr_t *)(void *)b;
    int had = 1;
    if (h->magic != ST_MAGIC || h->version != ST_VERSION) {
        kmemset(b, 0, ST_TOTAL);
        h->version = ST_VERSION;
        h->boot = 0;
        put(0, ST_TOTAL);
        h->magic = ST_MAGIC;   /* 中身の後に印 */
        put(0, sizeof(h->magic));
        had = 0;
    }
    h->boot++;
    put(0, sizeof(*h));
    /* 段階 13.4: 接続の記録は前の起動のもの(その接続はもう無い)なので空にする */
    kmemset(b + s_area[VFS_ST_CONN].off, 0, s_area[VFS_ST_CONN].size);
    put(s_area[VFS_ST_CONN].off, s_area[VFS_ST_CONN].size);
    fence_now();
    osal_log(OSAL_LOG_INFO, "stable: %s、起動 %u 回目\n", had ? "前の記録を読んだ" : "記録が無いので作った", h->boot);
    return had;
}

int vfs_stable_ok(void) { return s_base != NULL; }
uint32_t vfs_stable_boot(void) { return s_base ? ((const st_hdr_t *)(const void *)s_base)->boot : 0u; }

void *vfs_stable_area(uint32_t id, uint32_t *size)
{
    if (s_base == NULL || id >= VFS_ST_AREAS_) return NULL;
    if (size) *size = s_area[id].size;
    return s_base + s_area[id].off;
}

void vfs_stable_write(uint32_t id, uint32_t off, uint32_t len)
{
    if (s_base == NULL || id >= VFS_ST_AREAS_ || off > s_area[id].size || len > s_area[id].size - off) return;
    put(s_area[id].off + off, len);
}

void vfs_stable_fence(void)
{
    if (s_base == NULL || !s_dirty || s_late) return;
    fence_now();
}

int vfs_stable_is_own(const void *p)
{
    const uintptr_t a = (uintptr_t)p;
#define OWN(v) (a - ((uintptr_t)&(v) & ~(uintptr_t)7u) < sizeof(v) + 7u)
    return OWN(s_dirty) || OWN(s_dirty_t) || OWN(s_last_fence) || OWN(s_st);
#undef OWN
}
void vfs_stable_resync(void)
{
    if (s_base == NULL) return;
    for (uint32_t i = 0; i < VFS_ST_AREAS_; i++) put(s_area[i].off, s_area[i].size);
    fence_now();
}

void vfs_stable_set_late(uint32_t sec) { s_late = sec; }

const void *vfs_stable_area_in(const void *base, uint32_t size, uint32_t id, uint32_t *asize)
{
    if (base == NULL || size < ST_TOTAL || id >= VFS_ST_AREAS_) return NULL;
    const st_hdr_t *h = (const st_hdr_t *)base;
    if (h->magic != ST_MAGIC || h->version != ST_VERSION) return NULL;
    if (asize) *asize = s_area[id].size;
    return (const uint8_t *)base + s_area[id].off;
}

void vfs_stable_tick(void)
{
    if (s_base == NULL || !s_dirty || !s_late) return;
    if (get_us_from(s_dirty_t) < (uint64_t)s_late * 1000000u) return;
    fence_now();
    s_st.late_fences++;
}

void vfs_stable_clear(void)
{
    if (s_base == NULL) return;
    for (uint32_t i = 0; i < VFS_ST_AREAS_; i++) {
        kmemset(s_base + s_area[i].off, 0, s_area[i].size);
        put(s_area[i].off, s_area[i].size);
    }
    fence_now();
}

void vfs_stable_show(void)
{
    osal_log(OSAL_LOG_INFO, "stable: %s、起動 %u 回目、写し %llu 回(%llu バイト)、確定 %llu 回(遅らせた %llu)、%s%s\n",
             s_base ? "あり" : "無し", vfs_stable_boot(), (unsigned long long)s_st.writes, (unsigned long long)s_st.bytes,
             (unsigned long long)s_st.fences, (unsigned long long)s_st.late_fences, s_dirty ? "確定待ちあり" : "確定待ち無し",
             s_late ? "、陰性対照(応答の前に確定しない。まとめて確定する間隔は下の秒)" : "");
    if (s_late) osal_log(OSAL_LOG_INFO, "stable: 確定の間隔 %u 秒\n", s_late);
}

/* ---- 段階 13.4: TCP の接続の記録 ---- */
void vfs_conn_set(uint32_t slot, uint32_t lip, uint16_t lport, uint32_t rip, uint16_t rport)
{
    uint32_t sz = 0;
    vfs_conn_rec_t *t = (vfs_conn_rec_t *)vfs_stable_area(VFS_ST_CONN, &sz);
    if (t == NULL || slot >= VFS_CONN_SLOTS) return;
    vfs_conn_rec_t *e = &t[slot];
    e->lip = lip; e->rip = rip; e->lport = lport; e->rport = rport;
    e->in_use = 1;
    vfs_stable_write(VFS_ST_CONN, slot * (uint32_t)sizeof(*e), (uint32_t)sizeof(*e));
}

void vfs_conn_clear(uint32_t slot)
{
    uint32_t sz = 0;
    vfs_conn_rec_t *t = (vfs_conn_rec_t *)vfs_stable_area(VFS_ST_CONN, &sz);
    if (t == NULL || slot >= VFS_CONN_SLOTS || !t[slot].in_use) return;
    t[slot].in_use = 0;
    vfs_stable_write(VFS_ST_CONN, slot * (uint32_t)sizeof(vfs_conn_rec_t), 4u);
}
