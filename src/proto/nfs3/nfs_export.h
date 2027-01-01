#ifndef NFS_EXPORT_H
#define NFS_EXPORT_H
/*=================================================================
 * NFS のエクスポートとファイルハンドル(段階 3)。
 *
 * エクスポート = (パス, FS, 根のディレクトリ, 許す接続元, root_squash, anon の uid / gid, 読み出し専用, xprtsec, sec)。
 * パスは公開する名前("/名前" の 1 段だけ)で、根は FS のどのディレクトリでもよい(段階 17.2。前は FS の根だけ)。MOUNT の MNT は
 * パスとその下のディレクトリに答える。
 *
 * ファイルハンドル(40 バイト、ビッグエンディアン。段階 17.2 で版 2):
 *   [0..3]   magic 'U' 'F' 'H' '3'
 *   [4]      版(2)
 *   [5]      0
 *   [6..7]   エクスポートの番号
 *   [8..15]  FS の ID(mkfs が決める。再起動・再生の後も同じ)
 *   [16..23] inode 番号(使い回さない)
 *   [24..31] 世代(作った txn の番号)
 *   [32..39] 検査値 = SipHash-2-4(FS の鍵, [0..31] || エクスポートの根の inode と世代)
 * 起動し直しても同じ値になる(どれも FS の中に書いてある値だけで作る。番号は、同じ順に足すか id を決めて足す)。形が違えば
 * BADHANDLE、エクスポートが無い / FS の ID が違う / 検査値が違う / inode が無い・世代が違えば STALE。
 *
 * 外へ出られない: サーバが渡すハンドルは、根から名前で辿ったものだけ(根の ".." は根自身)。番地を書き換えたハンドルや、ほかの
 * エクスポートのハンドルの番号だけを変えたものは検査値で落ちる。検査値に根を入れてあるので、消した番号を別の根で使い回しても、前の
 * ハンドルは通らない。防げないもの: 渡した後にエクスポートの外へ名前を変えて移したファイルは、そのハンドルで触れるまま(knfsd の
 * no_subtree_check と同じ)。
 *
 * 表を変えるのはプロトコルのコアだけ。読むのは、NFSv3 ではどのコアでも(段階 29.5b): 変える間は s_seq を奇数にし、ほかのコアは
 * 読む前と後の番号が同じ偶数のときだけ読んだ値を使う(違えば、その呼び出しをプロトコルのコアへ渡してやり直す)。設定なので、プロトコルのコアの停止で巻き戻す領域には置かない(Makefile)。
 *
 * freestanding(klib だけ)。
 * ===============================================================*/
#include <stdint.h>
#include "vfs.h"
#include "netaddr.h"
#include "rpc.h"

#define NFS_FH_SIZE    40u
#define NFS_FH_MAGIC   0x55464833u
#define NFS_FH_VERSION 2u

#define NFS_EXPORTS        4096u
#define NFS_EXPORT_CLIENTS 8u
#define NFS_EXPORT_PATH    128u

typedef netaddr_net_t nfs_client_rule_t;   /* prefix 0 = 誰でも */

typedef struct {
    int       in_use;
    uint16_t  id;            /* 1〜NFS_EXPORTS */
    uint16_t  bkt, hnext;    /* パスの鎖(番号、0 = 終わり)*/
    uint32_t  gen;           /* 足すたびに変わる(長く覚える側が、番号が使い回されたことを見分ける)*/
    uint8_t   fh_key[16];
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
int  nfs_export_add_at(uint32_t id, const char *path, vfs_fs_t fs, const vfs_fh_t *root);   /* 番号を決めて(0 = 空いた一番若いもの)*/
int  nfs_export_del(uint32_t id);
/* 段階 29.5b: 表を変える間を囲む(入れ子にできる。nfs_export_* の関数は中で囲む。nfs_export_mut で得た欄を直に変えるときは自分で)*/
void nfs_export_edit_begin(void);
void nfs_export_edit_end(void);
void nfs_export_edit_reset(void);   /* 変えている途中でプロトコルのコアが止まった後に */
uint32_t nfs_export_rd_begin(void);       /* 読み始める。0 = 変えている途中 */
int  nfs_export_rd_ok(uint32_t seq);      /* 読んでいる間に変わらなかったか */
uint32_t nfs_export_del_fs(vfs_fs_t fs);         /* その FS のものを全部消す(unmount の前)。消した数 */
int  nfs_export_set_root(uint32_t id, vfs_fs_t fs, const vfs_fh_t *root);
const nfs_export_t *nfs_export_get_gen(uint32_t id, uint32_t gen);   /* 足した回も同じもの(NULL = もう無い)*/
uint32_t nfs_export_next(uint32_t id);           /* id より後の、使っている番号(0 = もう無い)*/
uint32_t nfs_export_count(void);
uint32_t nfs_export_cfg_gen(void);               /* 足す・消すたびに変わる(NFSv4 の擬似の根の change)*/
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
extern int      g_nfs_test_fh_nomac;
extern uint32_t g_nfs_fh_bad_mac;
void nfs_fh_encode(uint8_t out[NFS_FH_SIZE], const nfs_export_t *e, const vfs_fh_t *fh);
/* 0 = 読めた。-1 = 形が違う(BADHANDLE)、-2 = エクスポートが無い / FS が違う(STALE)*/
int  nfs_fh_decode(const uint8_t *p, uint32_t len, const nfs_export_t **e, vfs_fh_t *fh);

void nfs_export_show(void);

#endif /* NFS_EXPORT_H */
