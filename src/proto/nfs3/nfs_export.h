#ifndef NFS_EXPORT_H
#define NFS_EXPORT_H
/*=================================================================
 * NFS のエクスポートとファイルハンドル(段階 3)。
 *
 * エクスポート = (パス, FS, 接続元の許可の並び, root_squash, anon の uid / gid, 読み出し専用)。
 * この試作は FS の根だけをエクスポートする(MOUNT の MNT は登録したパスと一致したときだけ答える)。
 *
 * ファイルハンドル(32 バイト、ビッグエンディアン):
 *   [0..3]   magic 'U' 'F' 'H' '3'
 *   [4]      版(1)
 *   [5]      エクスポートの番号
 *   [6..7]   0
 *   [8..15]  FS の ID(mkfs が決める。再起動・再生の後も同じ)
 *   [16..23] inode 番号(使い回さない)
 *   [24..31] 世代(作った txn の番号)
 * 起動し直しても同じ値になる(どれも FS の中に書いてある値だけで作る)。形が違えば BADHANDLE、
 * エクスポートが無い / FS の ID が違う / inode が無い・世代が違えば STALE。
 *
 * freestanding(klib だけ)。
 * ===============================================================*/
#include <stdint.h>
#include "vfs.h"
#include "netaddr.h"
#include "rpc.h"

#define NFS_FH_SIZE    32u
#define NFS_FH_MAGIC   0x55464833u
#define NFS_FH_VERSION 1u

#define NFS_EXPORTS        4u
#define NFS_EXPORT_CLIENTS 8u
#define NFS_EXPORT_PATH    128u

typedef struct {
    netaddr_t addr;
    uint8_t   prefix;        /* 0 = 誰でも */
} nfs_client_rule_t;

typedef struct {
    int       in_use;
    uint8_t   id;
    char      path[NFS_EXPORT_PATH];
    vfs_fs_t  fs;
    vfs_fh_t  root;
    uint32_t  nclients;
    nfs_client_rule_t clients[NFS_EXPORT_CLIENTS];
    int       root_squash;   /* 1 = uid 0 を anon に(knfsd の既定と同じ)*/
    int       ro;
    uint32_t  anon_uid, anon_gid;
    /* 段階 8: 1 = TLS(RPC-with-TLS)で来た要求だけを受ける(knfsd の xprtsec=tls)。
     * 断り方は knfsd と同じ: v3 は MOUNT は通し、NFS の手続きで NFS3ERR_ACCES。v4 は擬似の根からエクスポートへ
     * 入るところ(LOOKUP)と PUTFH で NFS4ERR_WRONGSEC(SECINFO はふつうに答える)*/
    uint8_t   xprtsec_tls;
    /* 段階 14.3: 受ける資格の強さ(knfsd の sec=)。擬似の flavor(1 = sys、390003 / 4 / 5 = krb5 / krb5i / krb5p)を
     * 好む順に。既定は sys だけ。断り方は xprtsec と同じ(v3 = NFS3ERR_ACCES、v4 = NFS4ERR_WRONGSEC)。
     * SECINFO と MOUNT の flavor の並びはこの順で答える。AUTH_NONE は sys を許すときだけ受ける */
    uint32_t  nsec;
    uint32_t  sec[4];
} nfs_export_t;

/* 登録(起動時 / シェル)。戻り値 = 番号(負 = 失敗)。clients が 0 個のエクスポートは誰にも見せない */
int  nfs_export_add(const char *path, vfs_fs_t fs, const vfs_fh_t *root);
int  nfs_export_allow(int id, const netaddr_t *addr, uint8_t prefix);
void nfs_export_clear(void);
const nfs_export_t *nfs_export_get(uint32_t id);
const nfs_export_t *nfs_export_find(const char *path);
/* 接続元が許されているか。1 = 許す */
int  nfs_export_client_ok(const nfs_export_t *e, const netaddr_t *remote);
/* 運び手の守りが足りているか(xprtsec)。tls = 要求が TLS の上で来た(rpc_ctx_t の tls)。1 = 許す。断った数を数える */
int  nfs_export_tls_ok(const nfs_export_t *e, int tls);
extern uint32_t g_nfs_xprtsec_denied;
/* 運び手(xprtsec)と資格の強さ(sec=)の両方が足りているか。1 = 許す(段階 14.3)*/
int  nfs_export_sec_ok(const nfs_export_t *e, const rpc_ctx_t *ctx);
extern uint32_t g_nfs_wrongsec_denied;
/* sec= の並び("krb5p:krb5i:krb5:sys")を置く。0 = 成功 */
int  nfs_export_set_sec(nfs_export_t *e, const char *spec);
/* NFSv4 の SECINFO の答え(secinfo4<>)。e = NULL は擬似の根(全部のエクスポートの和)*/
void nfs_export_put_secinfo(xdr_enc_t *x, const nfs_export_t *e);
/* MOUNT v3 の auth_flavors<> */
void nfs_export_put_flavors(xdr_enc_t *x, const nfs_export_t *e);
nfs_export_t *nfs_export_mut(uint32_t id);

/* ハンドル */
void nfs_fh_encode(uint8_t out[NFS_FH_SIZE], const nfs_export_t *e, const vfs_fh_t *fh);
/* 0 = 読めた。-1 = 形が違う(BADHANDLE)、-2 = エクスポートが無い / FS が違う(STALE)*/
int  nfs_fh_decode(const uint8_t *p, uint32_t len, const nfs_export_t **e, vfs_fh_t *fh);

void nfs_export_show(void);

#endif /* NFS_EXPORT_H */
