/*=================================================================
 * SMB のセキュリティ記述子(段階 9、D7: mode + NFSv4 ACL。MS-DTYP 2.4)
 *
 * NT の ACL は FS の NFSv4 ACL(vfs_ace_t)へ写す。アクセスのマスクのビットは NFSv4 の ACE4_* と NT の FILE_* が同じ値なので
 * そのまま(GENERIC_* は FILE_GENERIC_* に展開する)。ACE の旗も 0x1〜0x8 は同じ値で、INHERITED だけ NT 0x10 ↔ NFSv4 0x80。
 *
 * SID と利用者:
 *   uid N  ↔ S-1-22-1-N(Samba の「Unix User」)、gid N ↔ S-1-22-2-N(「Unix Group」)
 *   EVERYONE@ ↔ S-1-1-0、INHERIT_ONLY の OWNER@ / GROUP@ ↔ CREATOR OWNER(S-1-3-0)/ CREATOR GROUP(S-1-3-1)
 *   ほかの SID(ドメインの利用者・SYSTEM など)は写せない: 持ち主 / グループなら断り、DACL の ACE なら落とす。
 * ACL を持たないファイルは mode から DACL を組み立てる(Samba の posix_acls.c の写し方に合わせる: rwx = FILE_ALL_ACCESS、
 * ほかは r = FILE_GENERIC_READ、w = FILE_GENERIC_WRITE(ディレクトリは DELETE_CHILD も)、x = FILE_GENERIC_EXECUTE。
 * 持ち主が group / other より少ないビットは DENY で落とす(knfsd と同じ形))。
 * 権限: ACL で許すビット + 持ち主はいつも READ_CONTROL / WRITE_DAC / WRITE_OWNER + 誰でも READ_ATTRIBUTES / SYNCHRONIZE。
 * ===============================================================*/
#include "smb_int.h"
#include "vfs_acl.h"
#include "klib.h"

enum { SD_SELF_RELATIVE = 0x8000u, SD_DACL_PRESENT = 0x0004u };
enum { SI_OWNER = 1u, SI_GROUP = 2u, SI_DACL = 4u };
enum { NT_INHERITED = 0x10u };
enum { M_READ_DATA = 0x1u, M_WRITE_DATA = 0x2u, M_APPEND = 0x4u, M_EXECUTE = 0x20u, M_DELETE_CHILD = 0x40u,
       M_READ_ATTR = 0x80u, M_WRITE_ATTR = 0x100u, M_READ_CONTROL = 0x20000u, M_WRITE_DAC = 0x40000u, M_WRITE_OWNER = 0x80000u, M_SYNC = 0x100000u };
#define G_READ  0x00120089u
#define G_WRITE 0x00120116u
#define G_EXEC  0x001200A0u

static uint32_t nt_of(uint32_t perm, int dir)
{
    if (perm == 7u) return SMB_SEC_ALL;
    uint32_t m = 0;
    if (perm & 4u) m |= G_READ;
    if (perm & 2u) m |= G_WRITE | (dir ? M_DELETE_CHILD : 0u);
    if (perm & 1u) m |= G_EXEC;
    return m;
}

static uint32_t deny_of(uint32_t perm, int dir)
{
    return ((perm & 4u) ? M_READ_DATA : 0u) | ((perm & 2u) ? (M_WRITE_DATA | M_APPEND | (dir ? M_DELETE_CHILD : 0u)) : 0u) |
           ((perm & 1u) ? M_EXECUTE : 0u);
}

static void ace_set(vfs_ace_t *e, uint8_t type, uint32_t mask, uint8_t who)
{
    kmemset(e, 0, sizeof(*e));
    e->type = type;
    e->who = who;
    e->mask = mask;
}

uint32_t smb_sec_from_mode(const vfs_attr_t *a, vfs_ace_t *out)
{
    const int dir = a->type == VFS_DIR;
    const uint32_t o = (a->mode >> 6) & 7u, g = (a->mode >> 3) & 7u, t = a->mode & 7u;
    const uint32_t odeny = ~o & (g | t) & 7u, gdeny = ~g & t & 7u;
    uint32_t n = 0;
    if (odeny) ace_set(&out[n++], VFS_ACE_DENY, deny_of(odeny, dir), VFS_ACE_WHO_OWNER);
    ace_set(&out[n++], VFS_ACE_ALLOW, nt_of(o, dir), VFS_ACE_WHO_OWNER);
    ace_set(&out[n++], VFS_ACE_ALLOW, nt_of(g, dir), VFS_ACE_WHO_GROUP);
    if (gdeny) ace_set(&out[n++], VFS_ACE_DENY, deny_of(gdeny, dir), VFS_ACE_WHO_GROUP);
    ace_set(&out[n++], VFS_ACE_ALLOW, nt_of(t, dir), VFS_ACE_WHO_EVERYONE);
    return n;
}

uint32_t smb_sec_access(const vfs_ace_t *a, uint32_t n, const vfs_cred_t *c, const vfs_attr_t *at)
{
    if (c->uid == 0) return SMB_SEC_ALL;
    uint32_t m = vfs_acl_allowed(a, n, c, at->uid, at->gid, SMB_SEC_ALL);
    /* 所有者は POSIX と同じく、読み取り専用でも属性(時刻・mode)を変えられる */
    if (c->uid == at->uid) m |= M_READ_CONTROL | M_WRITE_DAC | M_WRITE_OWNER | M_WRITE_ATTR;
    return m | M_READ_ATTR | M_SYNC;
}

/* ---- SID ---- */
static uint32_t sid_put(uint8_t *p, uint32_t auth, uint32_t cnt, uint32_t s0, uint32_t s1)
{
    p[0] = 1;
    p[1] = (uint8_t)cnt;
    kmemset(p + 2, 0, 5);
    p[7] = (uint8_t)auth;
    kst_le32(p + 8, s0);
    if (cnt > 1u) kst_le32(p + 12, s1);
    return 8u + 4u * cnt;
}

/* vfs_ace_t の who を SID に(p が NULL なら長さだけ)*/
static uint32_t sid_of_ace(uint8_t *p, const vfs_ace_t *e, const vfs_attr_t *at)
{
    uint8_t tmp[16];
    uint8_t *q = p ? p : tmp;
    switch (e->who) {
    case VFS_ACE_WHO_OWNER:
        return (e->flag & VFS_ACEF_INHERIT_ONLY) ? sid_put(q, 3, 1, 0, 0) : sid_put(q, 22, 2, 1, at->uid);
    case VFS_ACE_WHO_GROUP:
        return (e->flag & VFS_ACEF_INHERIT_ONLY) ? sid_put(q, 3, 1, 1, 0) : sid_put(q, 22, 2, 2, at->gid);
    case VFS_ACE_WHO_EVERYONE: return sid_put(q, 1, 1, 0, 0);
    default: return sid_put(q, 22, 2, (e->flag & VFS_ACEF_GROUP) ? 2u : 1u, e->id);
    }
}

uint32_t smb_sd_build(uint8_t *out, uint32_t cap, uint32_t secinfo, const vfs_attr_t *at, const vfs_ace_t *a, uint32_t n)
{
    /* 長さを先に数える(入らなければ書かない)*/
    uint32_t need = 20u;
    if (secinfo & SI_OWNER) need += 16u;
    if (secinfo & SI_GROUP) need += 16u;
    if (secinfo & SI_DACL) {
        need += 8u;
        for (uint32_t i = 0; i < n; i++) {
            if (a[i].type > VFS_ACE_DENY) continue;
            need += 8u + sid_of_ace(NULL, &a[i], at);
        }
    }
    if (need > cap) return need;
    kmemset(out, 0, need);
    out[0] = 1;
    kst_le16(out + 2, (uint16_t)(SD_SELF_RELATIVE | ((secinfo & SI_DACL) ? SD_DACL_PRESENT : 0u)));
    uint32_t off = 20u;
    if (secinfo & SI_OWNER) { kst_le32(out + 4, off); off += sid_put(out + off, 22, 2, 1, at->uid); }
    if (secinfo & SI_GROUP) { kst_le32(out + 8, off); off += sid_put(out + off, 22, 2, 2, at->gid); }
    if (secinfo & SI_DACL) {
        kst_le32(out + 16, off);
        uint8_t *acl = out + off;
        uint32_t k = 0, ao = 8u;
        for (uint32_t i = 0; i < n; i++) {
            if (a[i].type > VFS_ACE_DENY) continue;
            uint8_t *e = acl + ao;
            const uint32_t sl = sid_of_ace(e + 8, &a[i], at);
            e[0] = a[i].type;
            e[1] = (uint8_t)((a[i].flag & 0x0Fu) | ((a[i].flag & VFS_ACEF_INHERITED) ? NT_INHERITED : 0u));
            kst_le16(e + 2, (uint16_t)(8u + sl));
            kst_le32(e + 4, a[i].mask & SMB_SEC_ALL);
            ao += 8u + sl;
            k++;
        }
        acl[0] = 2;
        kst_le16(acl + 2, (uint16_t)ao);
        kst_le16(acl + 4, (uint16_t)k);
        off += ao;
    }
    return off;
}

/* SID を読む: 1 = 読めた(auth / cnt / s0 / s1)、0 = 範囲の外 */
static int sid_get(const uint8_t *sd, uint32_t len, uint32_t off, uint64_t *auth, uint32_t *cnt, uint32_t *s0, uint32_t *s1)
{
    if (off < 20u || off + 8u > len) return 0;
    const uint8_t *p = sd + off;
    const uint32_t c = p[1];
    if (p[0] != 1 || c > 15u || off + 8u + 4u * c > len) return 0;
    uint64_t a = 0;
    for (int i = 2; i < 8; i++) a = (a << 8) | p[i];
    *auth = a;
    *cnt = c;
    *s0 = c > 0 ? kld_le32(p + 8) : 0;
    *s1 = c > 1 ? kld_le32(p + 12) : 0;
    return 1;
}

static uint32_t gen_map(uint32_t m)
{
    if (m & 0x10000000u) m |= SMB_SEC_ALL;
    if (m & 0x80000000u) m |= G_READ;
    if (m & 0x40000000u) m |= G_WRITE;
    if (m & 0x20000000u) m |= G_EXEC;
    return m & SMB_SEC_ALL;
}

uint32_t smb_sd_parse(const uint8_t *sd, uint32_t len, uint32_t secinfo, const vfs_attr_t *at, vfs_ace_t *out, uint32_t cap,
                      smb_sd_in_t *r)
{
    kmemset(r, 0, sizeof(*r));
    r->uid = at->uid;
    r->gid = at->gid;
    if (len < 20u || sd[0] != 1) return ST_INVALID_PARAMETER;
    const uint32_t ctl = kld_le16(sd + 2);
    if (!(ctl & SD_SELF_RELATIVE)) return ST_INVALID_PARAMETER;
    const uint32_t oo = kld_le32(sd + 4), og = kld_le32(sd + 8), od = kld_le32(sd + 16);
    uint64_t au; uint32_t cnt, s0, s1;
    if ((secinfo & SI_OWNER) && oo) {
        if (!sid_get(sd, len, oo, &au, &cnt, &s0, &s1)) return ST_INVALID_PARAMETER;
        if (au == 22u && cnt == 2u && s0 == 1u) { r->has_owner = 1; r->uid = s1; }
        else if (!(secinfo & SMB_SD_LENIENT)) return ST_INVALID_OWNER;
    }
    if ((secinfo & SI_GROUP) && og) {
        if (!sid_get(sd, len, og, &au, &cnt, &s0, &s1)) return ST_INVALID_PARAMETER;
        if (au == 22u && cnt == 2u && s0 == 2u) { r->has_group = 1; r->gid = s1; }
        else if (!(secinfo & SMB_SD_LENIENT)) return ST_INVALID_PRIMARY_GROUP;
    }
    if (!(secinfo & SI_DACL)) return ST_SUCCESS;
    r->has_dacl = 1;
    if (!(ctl & SD_DACL_PRESENT) || od == 0) {
        /* NULL DACL: 誰でも全部 */
        if (cap < 1u) return ST_INVALID_PARAMETER;
        ace_set(&out[0], VFS_ACE_ALLOW, SMB_SEC_ALL, VFS_ACE_WHO_EVERYONE);
        r->n = 1;
        return ST_SUCCESS;
    }
    if (od < 20u || od + 8u > len) return ST_INVALID_PARAMETER;
    const uint8_t *acl = sd + od;
    const uint32_t asz = kld_le16(acl + 2), ac = kld_le16(acl + 4);
    if ((acl[0] != 2 && acl[0] != 4) || asz < 8u || od + asz > len) return ST_INVALID_PARAMETER;
    uint32_t ao = 8u, k = 0;
    for (uint32_t i = 0; i < ac; i++) {
        if (ao + 8u > asz) return ST_INVALID_PARAMETER;
        const uint8_t *e = acl + ao;
        const uint32_t esz = kld_le16(e + 2);
        if (esz < 8u || ao + esz > asz) return ST_INVALID_PARAMETER;
        ao += esz;
        if (e[0] > 1u) continue;   /* 許す / 拒む のほか(object の ACE・監査)は持たない */
        const uint8_t *sp = e + 8;
        if (esz < 16u || sp[0] != 1 || sp[1] > 15u || 8u + 8u + 4u * sp[1] > esz) return ST_INVALID_PARAMETER;
        au = 0;
        for (int j = 2; j < 8; j++) au = (au << 8) | sp[j];
        cnt = sp[1];
        s0 = cnt > 0 ? kld_le32(sp + 8) : 0;
        s1 = cnt > 1 ? kld_le32(sp + 12) : 0;
        const uint8_t f = e[1];
        vfs_ace_t x;
        ace_set(&x, e[0], gen_map(kld_le32(e + 4)), VFS_ACE_WHO_EVERYONE);
        x.flag = (uint8_t)((f & 0x0Fu) | ((f & NT_INHERITED) ? VFS_ACEF_INHERITED : 0u));
        if (au == 1u && cnt == 1u && s0 == 0u) {
            x.who = VFS_ACE_WHO_EVERYONE;
        } else if (au == 3u && cnt == 1u && (s0 == 0u || s0 == 1u)) {
            /* CREATOR OWNER / GROUP: 子に渡すためだけのもの(継承の旗が無ければ意味が無い)*/
            if (!(f & 0x3u)) continue;
            x.who = s0 == 0u ? VFS_ACE_WHO_OWNER : VFS_ACE_WHO_GROUP;
            x.flag |= VFS_ACEF_INHERIT_ONLY;
        } else if (au == 22u && cnt == 2u && s0 == 1u) {
            if (s1 == r->uid) x.who = VFS_ACE_WHO_OWNER;
            else { x.who = VFS_ACE_WHO_ID; x.id = s1; }
        } else if (au == 22u && cnt == 2u && s0 == 2u) {
            if (s1 == r->gid) x.who = VFS_ACE_WHO_GROUP;
            else { x.who = VFS_ACE_WHO_ID; x.id = s1; x.flag |= VFS_ACEF_GROUP; }
        } else {
            continue;   /* 写せない SID は落とす */
        }
        if (k >= cap) return ST_INVALID_PARAMETER;
        out[k++] = x;
    }
    r->n = k;
    return ST_SUCCESS;
}

/* ---- NT のセキュリティ記述子そのものを持つ(段階 9、D7。smb2_file.c の sd_* が拡張属性に置く)----
 * FS の ACL に変換できない SID(AUTHENTICATED USERS・BUILTIN\Users・持ち主 Everyone など)や NULL DACL も、
 * 受けたとおりに問い合わせへ返すため。置くのは受けた部分(持ち主・グループ・DACL)だけで、置いたときの FS の権限
 * (uid・gid・mode・ACL)のハッシュを添える。ハッシュが合わなければ(NFS で権限が変わったなど)置いたものは使わない。*/

/* SD にある部分(SI_OWNER / SI_GROUP / SI_DACL。DACL は DACL_PRESENT で、位置が 0 なら NULL DACL)*/
uint32_t smb_sd_parts(const uint8_t *sd, uint32_t len)
{
    if (len < 20u || sd[0] != 1) return 0;
    uint32_t p = 0;
    if (kld_le32(sd + 4)) p |= SI_OWNER;
    if (kld_le32(sd + 8)) p |= SI_GROUP;
    if (kld_le16(sd + 2) & SD_DACL_PRESENT) p |= SI_DACL;
    return p;
}

/* off にある SID の長さ(読めなければ 0)*/
static uint32_t sid_len_at(const uint8_t *sd, uint32_t len, uint32_t off)
{
    if (off < 20u || off + 8u > len) return 0;
    const uint32_t c = sd[off + 1];
    if (sd[off] != 1 || c > 15u || off + 8u + 4u * c > len) return 0;
    return 8u + 4u * c;
}

uint32_t smb_sd_compose(uint8_t *out, uint32_t cap, const uint8_t *const src[3], const uint32_t slen[3])
{
    uint32_t need = 20u, po[3] = { 0, 0, 0 }, pl[3] = { 0, 0, 0 };
    for (uint32_t i = 0; i < 2u; i++) {
        if (!src[i]) continue;
        po[i] = kld_le32(src[i] + 4u + 4u * i);
        pl[i] = sid_len_at(src[i], slen[i], po[i]);
        if (!pl[i]) return 0;
        need += pl[i];
    }
    if (src[2]) {
        if (slen[2] < 20u) return 0;
        po[2] = kld_le32(src[2] + 16);
        if (po[2]) {
            if (po[2] < 20u || po[2] + 8u > slen[2]) return 0;
            pl[2] = kld_le16(src[2] + po[2] + 2u);
            if (pl[2] < 8u || po[2] + pl[2] > slen[2]) return 0;
            need += pl[2];
        }
    }
    if (need > cap) return need;
    kmemset(out, 0, 20);
    out[0] = 1;
    kst_le16(out + 2, (uint16_t)(SD_SELF_RELATIVE | (src[2] ? SD_DACL_PRESENT : 0u)));
    uint32_t o = 20u;
    for (uint32_t i = 0; i < 3u; i++) {
        if (!pl[i]) continue;
        kst_le32(out + (i < 2u ? 4u + 4u * i : 16u), o);
        kmemcpy(out + o, src[i] + po[i], pl[i]);
        o += pl[i];
    }
    return o;
}

uint32_t smb_sd_norm(const uint8_t *sd, uint32_t len, uint32_t parts, uint8_t *out, uint32_t cap)
{
    if (len < 20u) return 0;
    const uint8_t *src[3] = { (parts & SI_OWNER) && kld_le32(sd + 4) ? sd : NULL, (parts & SI_GROUP) && kld_le32(sd + 8) ? sd : NULL,
                              NULL };
    const uint32_t sl[3] = { len, len, len };
    const uint32_t n = smb_sd_compose(out, cap, src, sl);
    if (n == 0 || n > cap) return 0;
    if (!(parts & SI_DACL)) return n;
    kst_le16(out + 2, (uint16_t)(SD_SELF_RELATIVE | SD_DACL_PRESENT));
    const uint32_t od = kld_le32(sd + 16);
    if (!(kld_le16(sd + 2) & SD_DACL_PRESENT) || od == 0) return n;   /* NULL DACL */
    if (od < 20u || od + 8u > len) return 0;
    const uint8_t *acl = sd + od;
    const uint32_t asz = kld_le16(acl + 2), ac = kld_le16(acl + 4);
    if (asz < 8u || od + asz > len || n + 8u > cap) return 0;
    uint8_t *d = out + n;
    uint32_t ao = 8u, w = 8u, k = 0;
    for (uint32_t i = 0; i < ac; i++) {
        if (ao + 8u > asz) return 0;
        const uint8_t *e = acl + ao;
        const uint32_t esz = kld_le16(e + 2);
        if (esz < 8u || ao + esz > asz) return 0;
        ao += esz;
        if (e[0] > 1u) continue;   /* 許す / 拒むのほかは持たない(smb_sd_parse と同じ)*/
        const uint8_t *sp = e + 8;
        if (esz < 16u || sp[0] != 1 || sp[1] > 15u || 8u + 8u + 4u * sp[1] > esz) return 0;
        const uint32_t sidl = 8u + 4u * sp[1];
        uint64_t au = 0;
        for (int j = 2; j < 8; j++) au = (au << 8) | sp[j];
        /* 継承の旗の無い CREATOR OWNER / GROUP は意味が無いので落とす(smb_sd_parse と同じ)*/
        if (au == 3u && sp[1] == 1u && kld_le32(sp + 8) <= 1u && !(e[1] & 0x3u)) continue;
        if (n + w + 8u + sidl > cap) return 0;
        uint8_t *x = d + w;
        x[0] = e[0];
        x[1] = (uint8_t)(e[1] & 0x1Fu);
        kst_le16(x + 2, (uint16_t)(8u + sidl));
        kst_le32(x + 4, gen_map(kld_le32(e + 4)));
        kmemcpy(x + 8, sp, sidl);
        w += 8u + sidl;
        k++;
    }
    d[0] = 2;
    d[1] = 0;
    kst_le16(d + 2, (uint16_t)w);
    kst_le16(d + 4, (uint16_t)k);
    d[6] = d[7] = 0;
    kst_le32(out + 16, n);
    return n + w;
}

static uint64_t fnv(uint64_t h, uint32_t v)
{
    for (int i = 0; i < 4; i++) { h ^= (v >> (8 * i)) & 0xFFu; h *= 0x100000001B3ull; }
    return h;
}

uint64_t smb_sd_hash(const vfs_attr_t *a, const vfs_ace_t *acl, uint32_t n)
{
    uint64_t h = 0xCBF29CE484222325ull;
    h = fnv(h, a->uid);
    h = fnv(h, a->gid);
    h = fnv(h, a->mode & 07777u);
    h = fnv(h, a->has_acl ? 1u : 0u);
    if (a->has_acl) {
        h = fnv(h, n);
        for (uint32_t i = 0; i < n; i++) {
            h = fnv(h, (uint32_t)acl[i].type | ((uint32_t)acl[i].flag << 8) | ((uint32_t)acl[i].who << 16));
            h = fnv(h, acl[i].mask);
            h = fnv(h, acl[i].id);
        }
    }
    return h;
}
