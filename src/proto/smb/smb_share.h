#ifndef SMB_SHARE_H
#define SMB_SHARE_H
/*=================================================================
 * SMB の共有の表(段階 17.2 で smb2.c から分けた)。
 *
 * 共有 = (名前, FS, 根のディレクトリ, 読み出し専用, 暗号の必須, 許す接続元)。根は FS のどのディレクトリでもよい。SMB の要求は
 * 名前の道だけでファイルを指し、".." は道の上で畳んで根より上を断る(smb2_file.c の path_in)ので、共有の外へは出られない。
 *
 * 触るのはプロトコルのコア(コア 0)だけ。表は設定なので、コア 0 の停止で巻き戻すプロトコルの領域には置かない(Makefile)。途中で
 * 止まっても使えるように、足すときは in_use を最後に立て、消すときは初めに下ろす(名前の鎖に残った項目は in_use で見分ける)。
 * ===============================================================*/
#include <stdint.h>
#include "vfs.h"
#include "netaddr.h"

#define SMB_SHARES        4096u
#define SMB_SHARE_NAME    81u      /* 80 文字まで(MS-SRVS 2.2.4.x)*/
#define SMB_SHARE_CLIENTS 8u
#define SMB_ACCESS_RO     0x001200A9u   /* 読み出し専用の共有で与えてよいもの(FILE_GENERIC_READ | FILE_GENERIC_EXECUTE)*/

typedef struct {
    int       in_use;
    uint32_t  gen;           /* 足すたびに変わる。ツリーが覚え、違えば NETWORK_NAME_DELETED */
    char      name[SMB_SHARE_NAME];
    uint8_t   ipc, encrypt, ro, nclients;
    vfs_fs_t  fs;
    vfs_fh_t  root;
    uint16_t  bkt, hnext;    /* 名前の鎖(番号 + 1、0 = 終わり)*/
    netaddr_net_t clients[SMB_SHARE_CLIENTS];   /* 0 個 = 誰でも */
} smb_share_t;

/* 戻り値 = 番号、負 = 同じ名前がある・一杯・名前の誤り */
int  smb_share_add(const char *name, vfs_fs_t fs, const vfs_fh_t *root);
int  smb_share_find(const char *name);              /* 番号、-1 = 無い。大小文字を区別しない(ASCII)*/
smb_share_t *smb_share_get(int id);                 /* NULL = 無い */
int  smb_share_del(int id);
uint32_t smb_share_del_fs(vfs_fs_t fs);             /* その FS の共有を全部消す(unmount の前)。消した数 */
int  smb_share_allow(int id, const netaddr_t *addr, uint8_t prefix);
int  smb_share_client_ok(const smb_share_t *s, uint32_t ip);
uint32_t smb_share_count(void);
void smb_share_show(void);

#endif /* SMB_SHARE_H */
