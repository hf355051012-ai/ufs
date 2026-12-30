/*=================================================================
 * NFSv4 の属性(段階 5): bitmap4 と fattr4 の組み立て・読み取り。
 *
 * 返す属性(supported_attrs)は knfsd が NFSv4.1 で返すものに合わせた(acl / aclsupport は段階 5 の D7 で足した)。
 * owner / owner_group は数字の文字列("1000")。AUTH_SYS の客には knfsd も既定で数字を返す(nfs4_disable_idmapping)。
 * 数字の文字列のほか、名前("名前@ドメイン")は RPCSEC_GSS の身元の表(rpc_gss_user_add / group_add)から引く(段階 14.3)。
 * 表に無ければ BADOWNER。
 * SETATTR で受ける属性: size / mode / owner / owner_group / time_access_set / time_modify_set / acl。ほかの supported の
 * 属性は読み出し専用なので INVAL、supported でないものは ATTRNOTSUPP(RFC 8881 18.30.3、knfsd と同じ順で調べる)。
 * ===============================================================*/
#include "nfs4_int.h"
#include "klib.h"

static const uint8_t s_attrs[] = {
    FATTR4_SUPPORTED_ATTRS, FATTR4_TYPE, FATTR4_FH_EXPIRE_TYPE, FATTR4_CHANGE, FATTR4_SIZE, FATTR4_LINK_SUPPORT,
    FATTR4_SYMLINK_SUPPORT, FATTR4_NAMED_ATTR, FATTR4_FSID, FATTR4_UNIQUE_HANDLES, FATTR4_LEASE_TIME,
    FATTR4_RDATTR_ERROR, FATTR4_ACL, FATTR4_ACLSUPPORT, FATTR4_CANSETTIME, FATTR4_CASE_INSENSITIVE, FATTR4_CASE_PRESERVING,
    FATTR4_CHOWN_RESTRICTED, FATTR4_FILEHANDLE, FATTR4_FILEID, FATTR4_FILES_AVAIL, FATTR4_FILES_FREE,
    FATTR4_FILES_TOTAL, FATTR4_HOMOGENEOUS, FATTR4_MAXFILESIZE, FATTR4_MAXLINK, FATTR4_MAXNAME, FATTR4_MAXREAD,
    FATTR4_MAXWRITE, FATTR4_MODE, FATTR4_NO_TRUNC, FATTR4_NUMLINKS, FATTR4_OWNER, FATTR4_OWNER_GROUP, FATTR4_RAWDEV,
    FATTR4_SPACE_AVAIL, FATTR4_SPACE_FREE, FATTR4_SPACE_TOTAL, FATTR4_SPACE_USED, FATTR4_TIME_ACCESS,
    FATTR4_TIME_ACCESS_SET, FATTR4_TIME_CREATE, FATTR4_TIME_DELTA, FATTR4_TIME_METADATA, FATTR4_TIME_MODIFY,
    FATTR4_TIME_MODIFY_SET, FATTR4_MOUNTED_ON_FILEID, FATTR4_SUPPATTR_EXCLCREAT,
};
static const uint8_t s_writable[] = { FATTR4_SIZE, FATTR4_MODE, FATTR4_OWNER, FATTR4_OWNER_GROUP,
                                      FATTR4_TIME_ACCESS_SET, FATTR4_TIME_MODIFY_SET, FATTR4_ACL };

void n4a_supported(uint32_t bm[FATTR4_WORDS], uint32_t minor)
{
    kmemset(bm, 0, FATTR4_WORDS * 4u);
    for (uint32_t i = 0; i < sizeof(s_attrs); i++) bm_set(bm, s_attrs[i]);
    if (minor >= 2u) { bm_set(bm, FATTR4_XATTR_SUPPORT); bm_set(bm, FATTR4_OPEN_ARGUMENTS); }
}

static void writable(uint32_t bm[FATTR4_WORDS])
{
    kmemset(bm, 0, FATTR4_WORDS * 4u);
    for (uint32_t i = 0; i < sizeof(s_writable); i++) bm_set(bm, s_writable[i]);
}

int n4a_needs_fsstat(const uint32_t req[FATTR4_WORDS])
{
    return bm_has(req, FATTR4_FILES_AVAIL) || bm_has(req, FATTR4_FILES_FREE) || bm_has(req, FATTR4_FILES_TOTAL) ||
           bm_has(req, FATTR4_SPACE_AVAIL) || bm_has(req, FATTR4_SPACE_FREE) || bm_has(req, FATTR4_SPACE_TOTAL) ||
           bm_has(req, FATTR4_CASE_INSENSITIVE);   /* 大小文字を区別しない FS かは FS の性質(D6)*/
}

void n4a_get_bitmap(xdr_dec_t *d, uint32_t bm[FATTR4_WORDS])
{
    kmemset(bm, 0, FATTR4_WORDS * 4u);
    const uint32_t n = xdr_get_u32(d);
    if (n > 64u) { d->err = 1; return; }
    for (uint32_t i = 0; i < n; i++) {
        const uint32_t w = xdr_get_u32(d);
        if (i < FATTR4_WORDS) bm[i] = w;
    }
}

void n4a_put_bitmap(xdr_enc_t *e, const uint32_t bm[FATTR4_WORDS])
{
    uint32_t n = FATTR4_WORDS;
    while (n > 0 && bm[n - 1u] == 0) n--;
    xdr_put_u32(e, n);
    for (uint32_t i = 0; i < n; i++) xdr_put_u32(e, bm[i]);
}

uint32_t n4a_type(uint32_t t)
{
    switch (t) {
    case VFS_REG: return NF4REG;
    case VFS_DIR: return NF4DIR;
    case VFS_LNK: return NF4LNK;
    case VFS_CHR: return NF4CHR;
    case VFS_BLK: return NF4BLK;
    case VFS_FIFO: return NF4FIFO;
    case VFS_SOCK: return NF4SOCK;
    default: return NF4REG;
    }
}

/* 時刻は FS の中では 1970 年からのナノ秒を符号付き(int64)として持つ(1678〜2262 年。1970 年より前は負)。
 * nfstime4 は秒が符号付き、ナノ秒は 0〜999999999 */
static void put_time(xdr_enc_t *e, uint64_t t)
{
    xdr_put_u64(e, (uint64_t)vfs_time_sec(t));
    xdr_put_u32(e, vfs_time_nsec(t));
}

static void put_id(xdr_enc_t *e, uint32_t id)
{
    char b[16];
    ksnprintf(b, sizeof(b), "%u", id);
    xdr_put_string(e, b);
}

/* ---- ACL(段階 5、D7)----
 * 持っている ACL はそのまま返す。持たないファイルは mode から組み立てる(knfsd の nfs4acl.c の _posix_to_nfsv4_one と同じ:
 * OWNER@ の拒否(GROUP@ か EVERYONE@ に許して持ち主に許さないもの)、OWNER@ の許可、GROUP@ の許可、GROUP@ の拒否
 * (EVERYONE@ に許して GROUP@ に許さないもの)、EVERYONE@ の許可。GROUP@ に IDENTIFIER_GROUP の旗は付けない(knfsd と同じ))*/
enum { ACE4_READ_DATA = 0x1u, ACE4_WRITE_DATA = 0x2u, ACE4_APPEND_DATA = 0x4u, ACE4_EXECUTE = 0x20u, ACE4_DELETE_CHILD = 0x40u,
       ACE4_READ_ATTRIBUTES = 0x80u, ACE4_WRITE_ATTRIBUTES = 0x100u, ACE4_READ_ACL = 0x20000u, ACE4_WRITE_ACL = 0x40000u,
       ACE4_SYNCHRONIZE = 0x100000u };
enum { ACL4_SUPPORT_ALLOW_ACL = 1u, ACL4_SUPPORT_DENY_ACL = 2u };

static uint32_t mask_of(uint32_t perm, int dir, int owner, int deny)
{
    uint32_t m = deny ? 0u : (ACE4_READ_ATTRIBUTES | ACE4_READ_ACL | ACE4_SYNCHRONIZE);
    if (owner && !deny) m |= ACE4_WRITE_ATTRIBUTES | ACE4_WRITE_ACL;
    if (perm & 4u) m |= ACE4_READ_DATA;
    if (perm & 2u) m |= ACE4_WRITE_DATA | ACE4_APPEND_DATA | (dir ? ACE4_DELETE_CHILD : 0u);
    if (perm & 1u) m |= ACE4_EXECUTE;
    return m;
}

static void put_ace(xdr_enc_t *e, uint32_t type, uint32_t flag, uint32_t mask, uint32_t who, uint32_t id)
{
    xdr_put_u32(e, type);
    xdr_put_u32(e, flag);
    xdr_put_u32(e, mask);
    if (who == VFS_ACE_WHO_OWNER) xdr_put_string(e, "OWNER@");
    else if (who == VFS_ACE_WHO_GROUP) xdr_put_string(e, "GROUP@");
    else if (who == VFS_ACE_WHO_EVERYONE) xdr_put_string(e, "EVERYONE@");
    else put_id(e, id);
}

static void put_acl(xdr_enc_t *e, const n4_attrsrc_t *s)
{
    if (s->acl) {
        xdr_put_u32(e, s->nacl);
        for (uint32_t i = 0; i < s->nacl; i++)
            put_ace(e, s->acl[i].type, s->acl[i].flag, s->acl[i].mask, s->acl[i].who, s->acl[i].id);
        return;
    }
    const uint32_t mode = s->a->mode, o = (mode >> 6) & 7u, g = (mode >> 3) & 7u, t = mode & 7u;
    const int dir = s->a->type == VFS_DIR;
    const uint32_t odeny = ~o & (g | t) & 7u, gdeny = ~g & t & 7u;
    const uint32_t pos = xdr_reserve_u32(e);
    uint32_t n = 0;
    if (odeny) { put_ace(e, VFS_ACE_DENY, 0, mask_of(odeny, dir, 1, 1), VFS_ACE_WHO_OWNER, 0); n++; }
    put_ace(e, VFS_ACE_ALLOW, 0, mask_of(o, dir, 1, 0), VFS_ACE_WHO_OWNER, 0); n++;
    put_ace(e, VFS_ACE_ALLOW, 0, mask_of(g, dir, 0, 0), VFS_ACE_WHO_GROUP, 0); n++;
    if (gdeny) { put_ace(e, VFS_ACE_DENY, 0, mask_of(gdeny, dir, 0, 1), VFS_ACE_WHO_GROUP, 0); n++; }
    put_ace(e, VFS_ACE_ALLOW, 0, mask_of(t, dir, 0, 0), VFS_ACE_WHO_EVERYONE, 0); n++;
    xdr_patch_u32(e, pos, n);
}

void n4a_encode(xdr_enc_t *e, const uint32_t req_in[FATTR4_WORDS], const n4_attrsrc_t *s)
{
    uint32_t sup[FATTR4_WORDS], req[FATTR4_WORDS];
    n4a_supported(sup, s->minor);
    for (uint32_t i = 0; i < FATTR4_WORDS; i++) req[i] = req_in[i] & sup[i];
    if (s->st == NULL) {   /* 空きの属性を引けなかった: 返さない */
        static const uint8_t fsa[] = { FATTR4_FILES_AVAIL, FATTR4_FILES_FREE, FATTR4_FILES_TOTAL, FATTR4_SPACE_AVAIL,
                                       FATTR4_SPACE_FREE, FATTR4_SPACE_TOTAL };
        if (!s->pseudo) for (uint32_t i = 0; i < sizeof(fsa); i++) req[fsa[i] / 32u] &= ~(1u << (fsa[i] % 32u));
    }
    if (s->a && s->a->has_acl && s->acl == NULL) req[0] &= ~(1u << FATTR4_ACL);   /* 引いていない ACL は返さない */
    if (!bm_has(req, FATTR4_RDATTR_ERROR) || s->rdattr_error == 0) req[0] &= ~(1u << FATTR4_RDATTR_ERROR);
    if (s->rdattr_error && bm_has(req_in, FATTR4_RDATTR_ERROR)) {   /* 引けなかった項目: rdattr_error だけ */
        kmemset(req, 0, sizeof(req));
        bm_set(req, FATTR4_RDATTR_ERROR);
    }
    n4a_put_bitmap(e, req);
    const uint32_t lenpos = xdr_reserve_u32(e);
    const uint32_t start = e->len;
    const vfs_attr_t *a = s->a;
    static const vfs_fsstat_t zst;
    const vfs_fsstat_t *st = s->st ? s->st : &zst;
    for (uint32_t n = 0; n < 96u; n++) {
        if (!bm_has(req, n)) continue;
        switch (n) {
        case FATTR4_SUPPORTED_ATTRS: n4a_put_bitmap(e, sup); break;
        case FATTR4_TYPE: xdr_put_u32(e, n4a_type(a->type)); break;
        case FATTR4_FH_EXPIRE_TYPE: xdr_put_u32(e, 0); break;   /* FH4_PERSISTENT */
        case FATTR4_CHANGE: xdr_put_u64(e, a->change); break;
        case FATTR4_SIZE: xdr_put_u64(e, a->type == VFS_DIR && a->size == 0 ? 4096u : a->size); break;
        case FATTR4_LINK_SUPPORT: case FATTR4_SYMLINK_SUPPORT: case FATTR4_UNIQUE_HANDLES: case FATTR4_CANSETTIME:
        case FATTR4_CASE_PRESERVING: case FATTR4_CHOWN_RESTRICTED: case FATTR4_HOMOGENEOUS: case FATTR4_NO_TRUNC:
            xdr_put_bool(e, 1);
            break;
        case FATTR4_NAMED_ATTR: xdr_put_bool(e, 0); break;
        case FATTR4_CASE_INSENSITIVE: xdr_put_bool(e, (st->flags & VFS_FS_CASEFOLD) != 0); break;
        case FATTR4_XATTR_SUPPORT: xdr_put_bool(e, !s->pseudo); break;
        case FATTR4_OPEN_ARGUMENTS: {   /* RFC 9754: 受ける OPEN の引数のビットマップ 5 つ */
            const uint32_t acc[1] = { (1u << 1) | (1u << 2) | (1u << 3) };            /* READ / WRITE / BOTH */
            const uint32_t deny[1] = { 0xFu };                                        /* NONE / READ / WRITE / BOTH */
            const uint32_t want[1] = { (1u << 1) | (1u << 2) | (1u << 3) | (1u << 4) }; /* READ / WRITE / ANY / NO_DELEG */
            const uint32_t claim[1] = { (1u << 0) | (1u << 1) | (1u << 4) };          /* NULL / PREVIOUS / FH */
            const uint32_t cmode[1] = { 0xFu };                                       /* UNCHECKED / GUARDED / EXCLUSIVE4 / 4_1 */
            const uint32_t *v[5] = { acc, deny, want, claim, cmode };
            for (int i = 0; i < 5; i++) { xdr_put_u32(e, 1u); xdr_put_u32(e, v[i][0]); }
            break;
        }
        case FATTR4_FSID: xdr_put_u64(e, s->pseudo ? 0u : a->fsid); xdr_put_u64(e, 0); break;
        case FATTR4_LEASE_TIME: xdr_put_u32(e, NFS4_LEASE_S); break;
        case FATTR4_RDATTR_ERROR: xdr_put_u32(e, s->rdattr_error); break;
        case FATTR4_ACL: put_acl(e, s); break;
        case FATTR4_ACLSUPPORT: xdr_put_u32(e, ACL4_SUPPORT_ALLOW_ACL | ACL4_SUPPORT_DENY_ACL); break;
        case FATTR4_FILEHANDLE: xdr_put_opaque(e, s->fh, s->fhlen); break;
        case FATTR4_FILEID: case FATTR4_MOUNTED_ON_FILEID: xdr_put_u64(e, a->ino); break;
        case FATTR4_FILES_AVAIL: case FATTR4_FILES_FREE: xdr_put_u64(e, st->free_files); break;
        case FATTR4_FILES_TOTAL: xdr_put_u64(e, st->total_files); break;
        case FATTR4_MAXFILESIZE: xdr_put_u64(e, (1ull << 44) - 1u); break;
        case FATTR4_MAXLINK: xdr_put_u32(e, 65000u); break;
        case FATTR4_MAXNAME: xdr_put_u32(e, 255u); break;
        case FATTR4_MAXREAD: case FATTR4_MAXWRITE: xdr_put_u64(e, NFS4_IO_MAX); break;
        case FATTR4_MODE: xdr_put_u32(e, a->mode & 07777u); break;
        case FATTR4_NUMLINKS: xdr_put_u32(e, a->nlink); break;
        case FATTR4_OWNER: put_id(e, a->uid); break;
        case FATTR4_OWNER_GROUP: put_id(e, a->gid); break;
        case FATTR4_RAWDEV: xdr_put_u32(e, a->rdev_major); xdr_put_u32(e, a->rdev_minor); break;
        case FATTR4_SPACE_AVAIL: xdr_put_u64(e, st->avail_bytes); break;
        case FATTR4_SPACE_FREE: xdr_put_u64(e, st->free_bytes); break;
        case FATTR4_SPACE_TOTAL: xdr_put_u64(e, st->total_bytes); break;
        case FATTR4_SPACE_USED: xdr_put_u64(e, a->type == VFS_DIR && a->used == 0 ? 4096u : a->used); break;
        case FATTR4_TIME_ACCESS: put_time(e, a->atime_ns); break;
        case FATTR4_TIME_CREATE: put_time(e, a->btime_ns); break;
        case FATTR4_TIME_DELTA: xdr_put_u64(e, 0); xdr_put_u32(e, 1u); break;
        case FATTR4_TIME_METADATA: put_time(e, a->ctime_ns); break;
        case FATTR4_TIME_MODIFY: put_time(e, a->mtime_ns); break;
        case FATTR4_SUPPATTR_EXCLCREAT: {   /* EXCLUSIVE4_1 で一緒に置ける属性(knfsd と同じ: size / mode / owner / group)*/
            uint32_t x[FATTR4_WORDS] = { 0, 0, 0 };
            bm_set(x, FATTR4_SIZE); bm_set(x, FATTR4_MODE); bm_set(x, FATTR4_OWNER); bm_set(x, FATTR4_OWNER_GROUP);
            n4a_put_bitmap(e, x);
            break;
        }
        default: break;   /* time_access_set / time_modify_set は書くだけの属性(読むと何も返さない)*/
        }
    }
    xdr_patch_u32(e, lenpos, e->len - start);
}

uint32_t n4a_name_to_id(const uint8_t *s, uint32_t n, int group, uint32_t *id)
{
    if (n == 0) return NFS4ERR_BADOWNER;
    uint64_t v = 0;
    for (uint32_t i = 0; i < n; i++) {
        if (s[i] < '0' || s[i] > '9' || n > 10u) {
            /* 名前("名前@ドメイン"):RPCSEC_GSS の身元の表から(段階 14.3。krb5 の客は名前で送る。ドメインは見ない)*/
            const int r = group ? rpc_gss_name_to_gid((const char *)s, n, id) : rpc_gss_name_to_uid((const char *)s, n, id);
            return r == 0 ? 0u : (uint32_t)NFS4ERR_BADOWNER;
        }
        v = v * 10u + (uint32_t)(s[i] - '0');
    }
    if (v > 0xFFFFFFFFull) return NFS4ERR_BADOWNER;
    *id = (uint32_t)v;
    return 0;
}

static uint32_t get_settime(xdr_dec_t *d, uint64_t *ns, int *now)
{
    const uint32_t how = xdr_get_u32(d);
    if (how == 0) { *now = 1; return 0; }          /* SET_TO_SERVER_TIME4 */
    if (how != 1) return NFS4ERR_BADXDR;
    const int64_t sec = (int64_t)xdr_get_u64(d);
    const uint32_t nsec = xdr_get_u32(d);
    if (nsec >= 1000000000u) return NFS4ERR_INVAL;
    *now = 0;
    /* FS の範囲(1901〜2486 年)に入らなければ端に寄せる(Linux の VFS も FS の範囲へ丸める)*/
    *ns = vfs_time_from_unix(sec, nsec);
    return 0;
}

/* ACL を読む: who は OWNER@ / GROUP@ / EVERYONE@ か数字の文字列(flag に IDENTIFIER_GROUP ならグループ)*/
static uint32_t get_acl(xdr_dec_t *a, n4_aclin_t *acl)
{
    const uint32_t n = xdr_get_u32(a);
    if (a->err) return NFS4ERR_BADXDR;
    if (n > acl->cap) return NFS4ERR_INVAL;
    uint32_t st = 0;
    for (uint32_t i = 0; i < n; i++) {
        vfs_ace_t *x = &acl->buf[i];
        const uint32_t type = xdr_get_u32(a), flag = xdr_get_u32(a), mask = xdr_get_u32(a);
        const uint8_t *w;
        const uint32_t wn = xdr_get_opaque(a, &w, NFS4_OPAQUE_LIMIT);
        if (a->err) return NFS4ERR_BADXDR;
        if (st) continue;
        if (type > VFS_ACE_ALARM || flag > 0xFFu) { st = NFS4ERR_INVAL; continue; }
        kmemset(x, 0, sizeof(*x));
        x->type = (uint8_t)type;
        x->flag = (uint8_t)flag;
        x->mask = mask;
        if (wn == 6u && kmemcmp(w, "OWNER@", 6u) == 0) x->who = VFS_ACE_WHO_OWNER;
        else if (wn == 6u && kmemcmp(w, "GROUP@", 6u) == 0) x->who = VFS_ACE_WHO_GROUP;
        else if (wn == 9u && kmemcmp(w, "EVERYONE@", 9u) == 0) x->who = VFS_ACE_WHO_EVERYONE;
        else {
            x->who = VFS_ACE_WHO_ID;
            st = n4a_name_to_id(w, wn, (flag & VFS_ACEF_GROUP) != 0, &x->id);
        }
    }
    if (st) return st;
    acl->n = n;
    acl->present = 1;
    return 0;
}

uint32_t n4a_decode_sattr(xdr_dec_t *d, uint32_t minor, vfs_sattr_t *sa, uint32_t set[FATTR4_WORDS], n4_aclin_t *acl)
{
    kmemset(sa, 0, sizeof(*sa));
    if (acl) { acl->n = 0; acl->present = 0; }
    uint32_t bm[FATTR4_WORDS];
    n4a_get_bitmap(d, bm);
    const uint8_t *p;
    const uint32_t len = xdr_get_opaque(d, &p, 65536u);
    if (d->err) return NFS4ERR_BADXDR;
    for (uint32_t i = 0; i < FATTR4_WORDS; i++) set[i] = bm[i];
    uint32_t sup[FATTR4_WORDS], wr[FATTR4_WORDS];
    n4a_supported(sup, minor);
    writable(wr);
    for (uint32_t i = 0; i < FATTR4_WORDS; i++) if (bm[i] & ~sup[i]) return NFS4ERR_ATTRNOTSUPP;
    if (acl == NULL && bm_has(bm, FATTR4_ACL)) return NFS4ERR_ATTRNOTSUPP;   /* 作るときの acl は受けない */
    for (uint32_t i = 0; i < FATTR4_WORDS; i++) if (bm[i] & ~wr[i]) return NFS4ERR_INVAL;
    xdr_dec_t a;
    xdr_dec_init(&a, p, len);
    uint32_t st = 0;
    for (uint32_t n = 0; n < 96u && st == 0; n++) {
        if (!bm_has(bm, n)) continue;
        switch (n) {
        case FATTR4_SIZE: sa->size = xdr_get_u64(&a); sa->mask |= VFS_SA_SIZE; break;
        case FATTR4_MODE: sa->mode = xdr_get_u32(&a) & 07777u; sa->mask |= VFS_SA_MODE; break;
        case FATTR4_ACL: st = get_acl(&a, acl); break;
        case FATTR4_OWNER: case FATTR4_OWNER_GROUP: {
            const uint8_t *s;
            const uint32_t sn = xdr_get_opaque(&a, &s, NFS4_OPAQUE_LIMIT);
            if (a.err) break;
            uint32_t id = 0;
            st = n4a_name_to_id(s, sn, n == FATTR4_OWNER_GROUP, &id);
            if (st) break;
            if (n == FATTR4_OWNER) { sa->uid = id; sa->mask |= VFS_SA_UID; }
            else { sa->gid = id; sa->mask |= VFS_SA_GID; }
            break;
        }
        case FATTR4_TIME_ACCESS_SET: case FATTR4_TIME_MODIFY_SET: {
            uint64_t ns = 0;
            int now = 0;
            st = get_settime(&a, &ns, &now);
            if (st) break;
            if (n == FATTR4_TIME_ACCESS_SET) { if (now) sa->mask |= VFS_SA_ATIME_NOW; else { sa->atime_ns = ns; sa->mask |= VFS_SA_ATIME; } }
            else { if (now) sa->mask |= VFS_SA_MTIME_NOW; else { sa->mtime_ns = ns; sa->mask |= VFS_SA_MTIME; } }
            break;
        }
        default: break;
        }
    }
    if (st) return st;
    if (a.err || a.off != a.len) return NFS4ERR_BADXDR;
    return 0;
}
