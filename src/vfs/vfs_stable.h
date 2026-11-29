#ifndef VFS_STABLE_H
#define VFS_STABLE_H
/*=================================================================
 * 安定記憶(段階 6、PLAN.md 6.2 / 6.3、D12 / D26)。
 *
 * 起動し直し(製品では相方への引き継ぎ)を越えて残す、プロトコルの小さな制御データ:
 *   - NFSv4: 取り戻してよい client の記録(RFC 8881 の stable storage)
 *   - NSM:   見張っている客と、自分の NSM の状態番号
 *
 * 置き場はブロック側の写しの領域(blk_ops_t の ic_mirror_base)。自分の側を書き換えたら vfs_stable_write() で
 * 相方の側へ写す(posted write)。**客へ応答を返す直前に vfs_stable_fence()**(RPC が呼ぶ。ic_fence = ダミーリード)。
 * 写しが溜まっていなければ何もしない。
 *
 * 書く順の約束: 項目の中身を書いてから「使っている」の印を書く(PCIe の posted write は順に届くので、印が届いていれば
 * 中身も届いている)。消すときは印だけを先に消す。
 *
 * freestanding(blk_api.h だけ)。
 * ===============================================================*/
#include <stdint.h>
#include "blk_api.h"

enum { VFS_ST_NFS4 = 0, VFS_ST_NSM = 1, VFS_ST_AREAS_ };

/* 起動時に 1 回。写しの領域を見て、前の中身が読めれば 1、無かった / 壊れていたので作り直したら 0、領域が無ければ負。
 * 起動の回数を 1 進めて記録する */
int      vfs_stable_attach(const blk_ops_t *ops);
int      vfs_stable_ok(void);
uint32_t vfs_stable_boot(void);                        /* 何回目の起動か(1 から)*/
/* 区画の自分の側(書いたら vfs_stable_write で写す)。大きさは size に */
void    *vfs_stable_area(uint32_t id, uint32_t *size);
void     vfs_stable_write(uint32_t id, uint32_t off, uint32_t len);
/* 応答の前に呼ぶ: 写しが溜まっていればダミーリードで確定する */
void     vfs_stable_fence(void);
/* 陰性対照(`stable late <秒>`): 応答の前に確定せず、tick でその秒数ごとにまとめて確定する(落ちると直前の記録が欠ける)。0 = 戻す */
void     vfs_stable_set_late(uint32_t sec);
void     vfs_stable_tick(void);
/* 全部を 0 に戻す(nfs start fresh)*/
void     vfs_stable_clear(void);
void     vfs_stable_show(void);

#endif /* VFS_STABLE_H */
