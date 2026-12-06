/*=================================================================
 * NFSv4.1 の状態の表(段階 5)。
 *
 *   client   : EXCHANGE_ID で作り(未確認)、最初の CREATE_SESSION で確認する。clientid の上 32 ビットは起動の値
 *              (g_n4_boot)なので、再起動の模擬の後の古い clientid は STALE_CLIENTID になる。
 *   session  : CREATE_SESSION で作る。sessionid = 起動の値 4 + 番号 4 + 乱数 8。スロットごとに seqid と応答のキャッシュ。
 *   持ち主   : open-owner / lock-owner = (client, 不透明な値)。
 *   stateid  : open と lock(other = 起動の値 4 + 番号 4 + 世代 4)。seqid は変えるたびに 1 進める(0 は飛ばす)。
 *              lock の stateid は (lock-owner, ファイル) ごと。範囲ロックの持ち主は lock-owner(VFS_LOWN_NFS4 | 番号)。
 *   lease    : SEQUENCE で延ばす。lease の 2 倍の間延ばさない client は消す(knfsd の courteous server と同じく、
 *              lease の切れた直後には消さない。衝突の判定で先に消すことはしない)。
 *   grace    : 起動したとき(n4s_boot)、安定記憶(vfs_stable)にある client の co_ownerid を「取り戻せる」記録にして
 *              grace に入る。記録は RECLAIM_COMPLETE で書き(応答の前に RPC が確定する)、client を捨てたら消す。
 *              記録にある client が全部 RECLAIM_COMPLETE を済ませ、NLM も待っていなければ grace を早く終える。
 *              grace が終わったら、戻ってこなかった client の記録を消す。再起動の模擬(n4s_restart)はメモリの中で同じことをする。
 * 1 つのコア(NFS のジョブ)からだけ触る。
 * ===============================================================*/
#include "nfs4_int.h"
#include "nlm.h"
#include "vfs_stable.h"
#include "klib.h"
#include "osal.h"

n4_client_t  g_n4_client[N4_CLIENTS];
n4_session_t g_n4_session[N4_SESSIONS];
uint32_t     g_n4_sess_cl[N4_SESSIONS];
n4_owner_t   g_n4_owner[N4_OWNERS];
n4_state_t   g_n4_state[N4_STATES];
uint32_t     g_n4_boot;
uint8_t      g_n4_write_verf[NFS4_VERIFIER];

static uint32_t s_clid_ctr;
static uint32_t s_gen;
static uint32_t s_grace_s = NFS4_LEASE_S;

/* 再起動の前に状態を持っていた client(co_ownerid)*/
static struct { int in_use; uint32_t len; uint8_t owner[NFS4_OPAQUE_LIMIT]; int seen; } s_rec[N4_RECLAIM];
static uint32_t s_nrec;          /* 起動で読んだ記録の数 */
static int      s_grace_was;
static uint64_t s_boot_t;        /* 起動の処理をした時刻(取り戻しにかかった時間を出す)*/

/* 安定記憶の NFSv4 の区画: 取り戻せる client(中身を書いてから印)*/
typedef struct { uint32_t in_use; uint32_t len; uint8_t owner[NFS4_OPAQUE_LIMIT]; } n4_disk_rec_t;
static n4_disk_rec_t *disk_recs(void)
{
    _Static_assert(N4_RECLAIM * sizeof(n4_disk_rec_t) <= 128u * 1024u, "NFSv4 の区画に入ること");
    return (n4_disk_rec_t *)vfs_stable_area(VFS_ST_NFS4, NULL);
}
static void disk_put(uint32_t i, uint32_t len) { vfs_stable_write(VFS_ST_NFS4, i * (uint32_t)sizeof(n4_disk_rec_t), len); }

static void new_boot(void)
{
    uint32_t r = 0;
    (void)osal_random(&r, sizeof(r));
    g_n4_boot = (uint32_t)(osal_wallclock_ns() / 1000000000ull) ^ (r & 0xFFu);
    if (g_n4_boot == 0) g_n4_boot = 1;
    kst_be32(g_n4_write_verf, g_n4_boot);
    (void)osal_random(g_n4_write_verf + 4, 4);
}

void n4s_init(void)
{
    if (g_n4_boot == 0) new_boot();
}

/* grace はサーバに 1 つ(NLM と共有。vfs_lock の grace)*/
int n4s_in_grace(void) { return vfs_lock_in_grace(ticks_to_us(timer_now())); }

void n4s_set_grace(uint32_t sec) { s_grace_s = sec; }
uint32_t n4s_grace_sec(void) { return s_grace_s; }

/* ---- client ---- */
uint32_t n4s_client_index(const n4_client_t *c) { return (uint32_t)(c - g_n4_client); }

n4_client_t *n4s_client_by_id(uint64_t clientid)
{
    const uint32_t i = (uint32_t)(clientid & 0xFFFu);   /* 番号は clientid の下 12 ビット(段階 10)*/
    if (i < N4_CLIENTS && g_n4_client[i].in_use && g_n4_client[i].clientid == clientid) return &g_n4_client[i];
    return NULL;
}

n4_client_t *n4s_client_by_owner(const uint8_t *owner, uint32_t len, int confirmed)
{
    for (uint32_t i = 0; i < N4_CLIENTS; i++) {
        n4_client_t *c = &g_n4_client[i];
        if (c->in_use && c->confirmed == confirmed && c->ownerlen == len && kmemcmp(c->owner, owner, len) == 0) return c;
    }
    return NULL;
}

n4_client_t *n4s_client_new(void)
{
    static uint32_t hint;   /* 空きを探し始める番号(1,088 個を毎回頭から舐めない)*/
    for (uint32_t k = 0; k < N4_CLIENTS; k++) {
        const uint32_t i = (hint + k) % N4_CLIENTS;
        n4_client_t *c = &g_n4_client[i];
        if (c->in_use) continue;
        hint = (i + 1u) % N4_CLIENTS;
        kmemset(c, 0, sizeof(*c));   /* 前に使った欄(reclaim_done / cs_reply など)を残さない */
        c->in_use = 1;
        /* clientid = 起動(上 32 ビット)+ 数え(20 ビット)+ 番号(下 12 ビット。n4s_client_by_id が直に引く)*/
        if (++s_clid_ctr >= 0xFFFFFu) s_clid_ctr = 1;
        c->clientid = ((uint64_t)g_n4_boot << 32) | ((uint64_t)s_clid_ctr << 12) | i;
        c->seq = 1;
        c->renewed = timer_now();
        return c;
    }
    /* 一杯: 状態も session も無い未確認の client、無ければ lease の切れた client(courteous で残していたもの)を捨てて使う */
    for (uint32_t i = 0; i < N4_CLIENTS; i++) {
        n4_client_t *c = &g_n4_client[i];
        if (!c->confirmed && !n4s_client_sessions(c)) { n4s_client_free(c); return n4s_client_new(); }
    }
    for (uint32_t i = 0; i < N4_CLIENTS; i++)
        if (n4s_courtesy_expire(i)) return n4s_client_new();
    return NULL;
}

static int pred_client_owner(uint64_t o, void *arg)
{
    const uint32_t ci = *(const uint32_t *)arg;
    if ((o >> 56) != (VFS_LOWN_NFS4 >> 56)) return 0;
    const uint32_t oi = (uint32_t)o;
    return oi < N4_OWNERS && g_n4_owner[oi].in_use && g_n4_owner[oi].client == ci;
}

static void unrecord(const n4_client_t *c)
{
    n4_disk_rec_t *d = disk_recs();
    if (d == NULL || !c->recorded) return;
    for (uint32_t i = 0; i < N4_CLIENTS; i++) {   /* 同じ持ち主の別の記録済みの client が居れば残す */
        const n4_client_t *o = &g_n4_client[i];
        if (o != c && o->in_use && o->recorded && o->ownerlen == c->ownerlen && kmemcmp(o->owner, c->owner, c->ownerlen) == 0) return;
    }
    for (uint32_t i = 0; i < N4_RECLAIM; i++) {
        if (d[i].in_use && d[i].len == c->ownerlen && kmemcmp(d[i].owner, c->owner, c->ownerlen) == 0) { d[i].in_use = 0; disk_put(i, 4u); }
    }
}

void n4s_record(n4_client_t *c)
{
    for (uint32_t i = 0; i < N4_RECLAIM; i++)
        if (s_rec[i].in_use && !s_rec[i].seen && s_rec[i].len == c->ownerlen && kmemcmp(s_rec[i].owner, c->owner, c->ownerlen) == 0) {
            s_rec[i].seen = 1;
            osal_log(OSAL_LOG_INFO, "nfs4: client %llx が取り戻し終えた(起動の処理から %llu ms)\n", (unsigned long long)c->clientid,
                     (unsigned long long)(get_us_from(s_boot_t) / 1000u));
        }
    n4_disk_rec_t *d = disk_recs();
    if (d == NULL || c->recorded) return;
    uint32_t fr = N4_RECLAIM;
    for (uint32_t i = 0; i < N4_RECLAIM; i++) {
        if (d[i].in_use && d[i].len == c->ownerlen && kmemcmp(d[i].owner, c->owner, c->ownerlen) == 0) { c->recorded = 1; return; }
        if (!d[i].in_use && fr == N4_RECLAIM) fr = i;
    }
    if (fr == N4_RECLAIM) { osal_log(OSAL_LOG_WARN, "nfs4: 安定記憶の client の記録が満杯(%u)\n", N4_RECLAIM); return; }
    d[fr].len = c->ownerlen;
    kmemcpy(d[fr].owner, c->owner, c->ownerlen);
    disk_put(fr, (uint32_t)sizeof(n4_disk_rec_t));
    d[fr].in_use = 1;
    disk_put(fr, 4u);
    c->recorded = 1;
}

void n4s_boot(int fresh)
{
    static int booted;
    n4_disk_rec_t *d = disk_recs();
    if (d == NULL || booted) return;
    booted = 1;
    kmemset(s_rec, 0, sizeof(s_rec));
    s_nrec = 0;
    for (uint32_t i = 0; i < N4_RECLAIM; i++) {
        if (!d[i].in_use) continue;
        if (fresh || d[i].len == 0 || d[i].len > NFS4_OPAQUE_LIMIT) { d[i].in_use = 0; disk_put(i, 4u); continue; }
        s_rec[s_nrec].in_use = 1;
        s_rec[s_nrec].len = d[i].len;
        kmemcpy(s_rec[s_nrec].owner, d[i].owner, d[i].len);
        s_nrec++;
    }
    vfs_stable_fence();
    s_boot_t = timer_now();
    if (s_nrec) vfs_lock_grace_begin(ticks_to_us(timer_now()), s_grace_s);
    osal_log(OSAL_LOG_INFO, "nfs4: 起動: 取り戻せる client %u%s\n", s_nrec, s_nrec ? "、grace に入る" : "");
}

/* grace の終わり(段階 6): 早く終えてよいか、終わったら戻ってこなかった client の記録を消す */
static void grace_tick(void)
{
    const int g = n4s_in_grace();
    if (g && s_nrec) {
        uint32_t seen = 0;
        for (uint32_t i = 0; i < N4_RECLAIM; i++) seen += s_rec[i].in_use && s_rec[i].seen;
        if (seen == s_nrec && nlm_boot_hosts() == 0) {
            vfs_lock_grace_end();
            osal_log(OSAL_LOG_INFO, "nfs4: 記録にある client %u が全部 RECLAIM_COMPLETE を済ませた。grace を終える\n", s_nrec);
        }
    }
    if (s_grace_was && !n4s_in_grace()) {
        n4_disk_rec_t *d = disk_recs();
        uint32_t purged = 0;
        for (uint32_t i = 0; d && i < N4_RECLAIM; i++) {
            if (!d[i].in_use) continue;
            int live = 0;
            for (uint32_t k = 0; k < N4_CLIENTS && !live; k++) {
                const n4_client_t *c = &g_n4_client[k];
                live = c->in_use && c->recorded && c->ownerlen == d[i].len && kmemcmp(c->owner, d[i].owner, d[i].len) == 0;
            }
            if (!live) { d[i].in_use = 0; disk_put(i, 4u); purged++; }
        }
        if (purged) osal_log(OSAL_LOG_INFO, "nfs4: grace の間に戻ってこなかった client の記録 %u を消した\n", purged);
        kmemset(s_rec, 0, sizeof(s_rec));
        s_nrec = 0;
    }
    s_grace_was = n4s_in_grace();
}

void n4s_client_free(n4_client_t *c)
{
    unrecord(c);
    uint32_t ci = n4s_client_index(c);
    (void)vfs_lock_release_if(pred_client_owner, &ci);
    for (uint32_t i = 0; i < N4_STATES; i++) if (g_n4_state[i].in_use && g_n4_state[i].client == ci) g_n4_state[i].in_use = 0;
    for (uint32_t i = 0; i < N4_OWNERS; i++) if (g_n4_owner[i].in_use && g_n4_owner[i].client == ci) g_n4_owner[i].in_use = 0;
    for (uint32_t i = 0; i < N4_SESSIONS; i++)
        if (g_n4_sess_cl[i] == ci + 1u) { g_n4_session[i].in_use = 0; g_n4_sess_cl[i] = 0; }
    c->in_use = 0;
}

int n4s_client_has_state(const n4_client_t *c)
{
    const uint32_t ci = n4s_client_index(c);
    for (uint32_t i = 0; i < N4_STATES; i++) if (g_n4_state[i].in_use && !g_n4_state[i].closed && g_n4_state[i].client == ci) return 1;
    return 0;
}

uint32_t n4s_client_sessions(const n4_client_t *c)
{
    const uint32_t ci = n4s_client_index(c);
    uint32_t n = 0;
    for (uint32_t i = 0; i < N4_SESSIONS; i++) n += g_n4_sess_cl[i] == ci + 1u;
    return n;
}

void n4s_renew(n4_client_t *c) { c->renewed = timer_now(); }

uint32_t n4s_lease_left(const n4_client_t *c)
{
    const uint64_t us = get_us_from(c->renewed);
    const uint64_t lease = (uint64_t)NFS4_LEASE_S * 1000000ull;
    return us >= lease ? 0u : (uint32_t)((lease - us) / 1000000ull);
}

int n4s_reclaimable(const uint8_t *owner, uint32_t len)
{
    for (uint32_t i = 0; i < N4_RECLAIM; i++)
        if (s_rec[i].in_use && s_rec[i].len == len && kmemcmp(s_rec[i].owner, owner, len) == 0) return 1;
    return 0;
}

#define N4_TICK_N 128u
void n4s_tick(void)
{
    /* 未確認の client は lease の間に確認されなければ消す(RFC 8881 18.35.4)。確認済みは lease の 2 倍延ばさなければ
     * 消す(それまでは courteous: 衝突したときだけ消す。n4s_courtesy_expire)。grace の間は消さない */
    grace_tick();
    vfs_stable_tick();
    if (n4s_in_grace()) return;
    const uint64_t lease = (uint64_t)NFS4_LEASE_S * 1000000ull;
    /* 1 回に N4_TICK_N 個ずつ(1,088 個の client を 1 step で舐めると 50 us を超える。段階 10)*/
    static uint32_t cur;
    for (uint32_t k = 0; k < N4_TICK_N; k++) {
        const uint32_t i = cur;
        cur = (cur + 1u) % N4_CLIENTS;
        n4_client_t *c = &g_n4_client[i];
        if (c->in_use && get_us_from(c->renewed) >= (c->confirmed ? 2ull * lease : lease)) {
            osal_log(OSAL_LOG_INFO, "nfs4: client %llx の lease が切れた。状態を捨てる\n", (unsigned long long)c->clientid);
            n4s_client_free(c);
        }
    }
}

static int pred_nfs4(uint64_t o, void *arg) { (void)arg; return (o >> 56) == (VFS_LOWN_NFS4 >> 56); }

void n4s_restart(void)
{
    /* 状態を持っていた確認済みの client を記録に残す */
    kmemset(s_rec, 0, sizeof(s_rec));
    uint32_t n = 0;
    for (uint32_t i = 0; i < N4_CLIENTS && n < N4_RECLAIM; i++) {
        const n4_client_t *c = &g_n4_client[i];
        if (!c->in_use || !c->confirmed || !c->had_state) continue;
        s_rec[n].in_use = 1;
        s_rec[n].len = c->ownerlen;
        kmemcpy(s_rec[n].owner, c->owner, c->ownerlen);
        n++;
    }
    (void)vfs_lock_release_if(pred_nfs4, NULL);   /* NFSv4 のロックだけ(NLM は `nlm restart` が別に模擬する)*/
    kmemset(g_n4_client, 0, sizeof(g_n4_client));
    kmemset(g_n4_session, 0, sizeof(g_n4_session));
    kmemset(g_n4_sess_cl, 0, sizeof(g_n4_sess_cl));
    kmemset(g_n4_owner, 0, sizeof(g_n4_owner));
    kmemset(g_n4_state, 0, sizeof(g_n4_state));
    new_boot();
    vfs_lock_grace_begin(ticks_to_us(timer_now()), s_grace_s);
    osal_log(OSAL_LOG_INFO, "nfs4: 再起動の模擬: 取り戻せる client %u、grace %u 秒\n", n, s_grace_s);
}

/* ---- session ---- */
n4_session_t *n4s_session_by_id(const uint8_t id[NFS4_SESSIONID])
{
    const uint32_t i = kld_be32(id + 4);   /* 番号は 4〜7 バイト目(n4s_session_new。段階 10)*/
    if (i < N4_SESSIONS && g_n4_session[i].in_use && kmemcmp(g_n4_session[i].id, id, NFS4_SESSIONID) == 0) return &g_n4_session[i];
    return NULL;
}

n4_session_t *n4s_session_new(uint32_t client)
{
    for (uint32_t i = 0; i < N4_SESSIONS; i++) {
        if (g_n4_sess_cl[i] != 0u) continue;   /* 影で探す(1 つ約 100 KiB の構造体を舐めない)*/
        n4_session_t *s = &g_n4_session[i];
        if (s->in_use) continue;
        g_n4_sess_cl[i] = client + 1u;
        kmemset(s, 0, offsetof(n4_session_t, slot));
        for (uint32_t k = 0; k < NFS4_SLOTS; k++) { s->slot[k].seqid = 0; s->slot[k].busy = 0; s->slot[k].cached = 0; }
        s->in_use = 1;
        s->client = client;
        kst_be32(s->id, g_n4_boot);
        kst_be32(s->id + 4, i);
        (void)osal_random(s->id + 8, 8);
        return s;
    }
    /* 一杯: lease の切れた client(courteous で残していたもの)を捨てて空ける */
    for (uint32_t i = 0; i < N4_CLIENTS; i++)
        if (i != client && n4s_courtesy_expire(i)) return n4s_session_new(client);
    return NULL;
}

void n4s_session_free(n4_session_t *s) { s->in_use = 0; g_n4_sess_cl[s - g_n4_session] = 0; }

/* ---- 持ち主 ---- */
uint32_t n4s_owner_get(uint32_t client, uint8_t kind, const uint8_t *d, uint32_t len, int create)
{
    uint32_t fr = N4_OWNERS;
    for (uint32_t i = 0; i < N4_OWNERS; i++) {
        n4_owner_t *o = &g_n4_owner[i];
        if (!o->in_use) { if (fr == N4_OWNERS) fr = i; continue; }
        if (o->client == client && o->kind == kind && o->len == len && kmemcmp(o->data, d, len) == 0) return i;
    }
    if (!create || fr == N4_OWNERS || len > NFS4_OPAQUE_LIMIT) return N4_OWNERS;
    n4_owner_t *o = &g_n4_owner[fr];
    o->in_use = 1;
    o->kind = kind;
    o->client = client;
    o->len = len;
    kmemcpy(o->data, d, len);
    return fr;
}

uint64_t n4s_lock_owner_id(uint32_t owner) { return VFS_LOWN_NFS4 | owner; }

/* ---- stateid ---- */
uint32_t n4s_state_index(const n4_state_t *s) { return (uint32_t)(s - g_n4_state); }

void n4s_stateid_of(const n4_state_t *s, nfs4_stateid_t *sid)
{
    sid->seqid = s->seqid;
    kst_be32(sid->other, g_n4_boot);
    kst_be32(sid->other + 4, n4s_state_index(s));
    kst_be32(sid->other + 8, s->idx_gen);
}

n4_state_t *n4s_state_new(uint8_t kind)
{
    for (uint32_t i = 0; i < N4_STATES; i++) {
        n4_state_t *s = &g_n4_state[i];
        if (s->in_use) continue;
        kmemset(s, 0, sizeof(*s));
        s->in_use = 1;
        s->kind = kind;
        s->seqid = 1;
        s->idx_gen = ++s_gen;
        return s;
    }
    /* 一杯: 閉じた番号を使い回す */
    for (uint32_t i = 0; i < N4_STATES; i++) {
        n4_state_t *s = &g_n4_state[i];
        if (s->closed) { s->in_use = 0; return n4s_state_new(kind); }
    }
    return NULL;
}

void n4s_state_free(n4_state_t *s)
{
    /* 閉じたら BAD_STATEID(古い stateid を見分けるのはしない)*/
    s->in_use = 0;
    /* その持ち主の state がもう無ければ持ち主も空ける(4.1 では持ち主の seqid を覚えておく要は無い)*/
    const uint32_t oi = s->owner;
    for (uint32_t i = 0; i < N4_STATES; i++) if (g_n4_state[i].in_use && g_n4_state[i].owner == oi) return;
    if (oi < N4_OWNERS && g_n4_owner[oi].kind == (s->kind == N4S_OPEN ? N4O_OPEN : N4O_LOCK) &&
        !vfs_lock_owner_any(n4s_lock_owner_id(oi)))
        g_n4_owner[oi].in_use = 0;
}

int n4s_is_special(const nfs4_stateid_t *sid, int *bypass)
{
    int z = 1, o = 1;
    for (uint32_t i = 0; i < NFS4_OTHER; i++) { if (sid->other[i] != 0) z = 0; if (sid->other[i] != 0xFF) o = 0; }
    if (z && sid->seqid == 0) { *bypass = 0; return 1; }
    if (o && sid->seqid == 0xFFFFFFFFu) { *bypass = 1; return 1; }
    return 0;
}

uint32_t n4s_state_find(const nfs4_stateid_t *sid, uint64_t want_client, n4_state_t **out)
{
    const uint32_t boot = kld_be32(sid->other);
    const uint32_t idx = kld_be32(sid->other + 4);
    const uint32_t gen = kld_be32(sid->other + 8);
    if (boot != g_n4_boot) {
        /* 前の起動の stateid(4.1 には STALE_STATEID は無い扱いで BAD_STATEID。knfsd も BAD_STATEID)*/
        return NFS4ERR_BAD_STATEID;
    }
    if (idx >= N4_STATES) return NFS4ERR_BAD_STATEID;
    n4_state_t *s = &g_n4_state[idx];
    if (!s->in_use || s->idx_gen != gen) return NFS4ERR_BAD_STATEID;
    if (want_client && g_n4_client[s->client].clientid != want_client) return NFS4ERR_BAD_STATEID;
    /* seqid: 0 は「いまのもの」(4.1)。古ければ OLD_STATEID、先なら BAD_STATEID */
    if (sid->seqid != 0 && sid->seqid != s->seqid) {
        if ((int32_t)(sid->seqid - s->seqid) < 0) return NFS4ERR_OLD_STATEID;
        return NFS4ERR_BAD_STATEID;
    }
    *out = s;
    return 0;
}

/* courteous server: 衝突の相手の client の lease が切れていれば、その client の状態を全部捨てる(knfsd と同じ)。1 = 捨てた */
int n4s_courtesy_expire(uint32_t client)
{
    if (client >= N4_CLIENTS || !g_n4_client[client].in_use) return 0;
    n4_client_t *c = &g_n4_client[client];
    if (n4s_lease_left(c) > 0 || n4s_in_grace()) return 0;
    osal_log(OSAL_LOG_INFO, "nfs4: lease の切れた client %llx の状態を、衝突したので捨てる\n", (unsigned long long)c->clientid);
    n4s_client_free(c);
    return 1;
}

int n4s_share_conflict(const vfs_lkey_t *k, uint32_t access, uint32_t deny, const n4_state_t *except)
{
    /* 衝突の相手が lease の切れた client なら捨てて見直す(相手が何人いても。client の数で終わる)*/
    for (uint32_t pass = 0; pass <= N4_CLIENTS; pass++) {
        uint32_t who = N4_CLIENTS;
        for (uint32_t i = 0; i < N4_STATES && who == N4_CLIENTS; i++) {
            const n4_state_t *s = &g_n4_state[i];
            if (!s->in_use || s->kind != N4S_OPEN || s->closed || s == except) continue;
            if (s->key.fsid != k->fsid || s->key.ino != k->ino) continue;
            if ((s->deny & access) || (s->access & deny)) who = s->client;
        }
        if (who == N4_CLIENTS) return 0;
        if (!n4s_courtesy_expire(who)) return 1;
    }
    return 1;
}

int n4s_open_has_locks(const n4_state_t *open)
{
    const uint32_t oi = n4s_state_index(open);
    for (uint32_t i = 0; i < N4_STATES; i++) {
        const n4_state_t *s = &g_n4_state[i];
        if (!s->in_use || s->kind != N4S_LOCK || s->open != oi) continue;
        if (vfs_lock_owner_has(&s->key, n4s_lock_owner_id(s->owner))) return 1;   /* その lock-owner がこのファイルに持つ */
    }
    return 0;
}

void n4s_show(void)
{
    uint32_t nc = 0, ncf = 0, ns = 0, no = 0, nop = 0, nlk = 0;
    for (uint32_t i = 0; i < N4_CLIENTS; i++) { nc += g_n4_client[i].in_use; ncf += g_n4_client[i].in_use && g_n4_client[i].confirmed; }
    for (uint32_t i = 0; i < N4_SESSIONS; i++) ns += g_n4_session[i].in_use;
    for (uint32_t i = 0; i < N4_OWNERS; i++) no += g_n4_owner[i].in_use;
    for (uint32_t i = 0; i < N4_STATES; i++) {
        if (!g_n4_state[i].in_use || g_n4_state[i].closed) continue;
        nop += g_n4_state[i].kind == N4S_OPEN;
        nlk += g_n4_state[i].kind == N4S_LOCK;
    }
    osal_log(OSAL_LOG_INFO, "nfs4: 起動の値 %08x、grace %s(%u 秒)、client %u(確認済み %u)、session %u、持ち主 %u、open %u、"
             "lock の stateid %u、範囲ロック %u\n", g_n4_boot, n4s_in_grace() ? "中" : "外", s_grace_s, nc, ncf, ns, no, nop,
             nlk, vfs_lock_count());
    for (uint32_t i = 0, shown = 0; i < N4_CLIENTS; i++) {
        const n4_client_t *c = &g_n4_client[i];
        if (!c->in_use) continue;
        if (++shown > 16u) continue;   /* 1,024 台のときに 1,000 行を出さない(数は上の行にある)*/
        osal_log(OSAL_LOG_INFO, "  client %llx %s 持ち主の長さ %u、lease の残り %u 秒%s%s\n", (unsigned long long)c->clientid,
                 c->confirmed ? "確認済み" : "未確認", c->ownerlen, n4s_lease_left(c), c->reclaim_ok ? " 取り戻せる" : "",
                 c->reclaim_done ? " RECLAIM_COMPLETE 済み" : "");
    }
}
