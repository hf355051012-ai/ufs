#ifndef SMB2_H
#define SMB2_H
/*=================================================================
 * SMB 3.1.1 のサーバ(段階 9)。仕様は MS-SMB2 / MS-NLMP / MS-SPNG(RFC 4178)/ MS-FSCC / MS-DTYP から書いた
 * (Samba のコードは GPL なので見ない。PLAN.md 段階 9 の危うさ)。
 *
 *   smb_svc.c   運び手: TCP 445(Direct TCP: 4 バイトの頭 = 0x00 + 24 ビットの長さ)。rpc_svc と同じ「枠」の方式で、
 *               1 本の接続の上で複数の要求が同時に進み、応答は終わった順に送る(SMB2 は MessageId で対応を取る)。
 *   smb2.c      ヘッダ・複合要求・署名(AES-CMAC)・暗号(AES-128-GCM)・クレジット・NEGOTIATE / SESSION_SETUP /
 *               LOGOFF / TREE_CONNECT / TREE_DISCONNECT / ECHO
 *   smb2_ntlm.c SPNEGO と NTLMSSP(NTLMv2)。利用者の表(名前・NT ハッシュ・uid / gid)
 *
 * 方言は 3.1.1 だけ(前認証の完全性 SHA-512 が前提)。
 * freestanding(osal / tcp / job / klib / vfs と crypto の部品)。
 * ===============================================================*/
#include <stdint.h>
#include "vfs.h"

#define SMB_PORT 445u

int  smb_svc_start(uint16_t port);
void smb_svc_show(void);
/* 受信のリングに留める WRITE の最小の長さ(段階 10 の区切り I。0 = 留めない)。 */
void smb_svc_set_hold_min(uint32_t bytes);
uint32_t smb_svc_hold_min(void);
/* 暗号の要求も受信のリングに留めて直に解くか(区切り M。0 = 写してから解く)。 */
void smb_svc_set_hold_enc(uint32_t on);
/* 受信のリングの端で折り返す WRITE も留めるか(区切り O。0 = 写す)。 */
void smb_svc_set_hold_wrap(uint32_t on);
uint32_t smb_svc_hold_wrap(void);
uint32_t smb_svc_hold_enc(void);
/* 写さずに参照で送る応答の最小の長さ(段階 10。0 = いつも送信のリングへ写す)。 */
void smb_svc_set_ref_min(uint32_t bytes);
uint32_t smb_svc_ref_min(void);
void smb_svc_set_iomax(uint32_t bytes);   /* MaxReadSize / MaxWriteSize(段階 10。64 KiB〜8 MiB)*/
uint32_t smb_svc_iomax(void);
int smb_svc_big_limit(uint32_t mib);   /* 試験用: 大きい I/O の共有の置き場を mib MiB に絞る(0 = 全部)。使っていれば -1 */
void smb_svc_stat_clear(void);
/* 接続を全部閉じる。戻り値 = 閉じた数 */
uint32_t smb_svc_drop(void);
/* 段階 13.4: 自分のアドレス ip(a.b.c.d を上位から詰めた値)で受けた接続を全部閉じ、そのセッションの開いたものは durable でも閉じる
 * (引き取った IP を相手側へ返すとき。客は相手側へ繋ぎ直して開き直す)。閉じた接続の数を返す */
uint32_t smb_svc_drop_ip(uint32_t ip);

void smb_svc_role_lost(unsigned from);   /* 段階 29.6c(rpc_svc_role_lost と同じ)*/
/* 段階 12 / 29.5d: プロトコルのコアの停止(core0.c)。rpc_svc.h の同じ名前の関数と同じ */
void smb_svc_quiesce(void);
int  smb_svc_quiesced(void);
void smb_svc_reboot(void);

int  smb2_init(void);
/* 1 = 全部の要求をプロトコルのコアの独占の中で動かす(調べと比べのため。段階 29.5d)*/
void smb2_set_all_home(int on);
int  smb2_all_home(void);
void smb2_show(void);
void smb2_reboot(void);   /* 段階 12: プロトコルを像へ戻した後の立て直し */

/* 共有の表は smb_share.h。共有を消した後に呼ぶ: そのツリーと開いたものを閉じる。閉じたツリーの数 */
uint32_t smb2_share_gone(void);
/* 1 = 全部のセッションを暗号化する(SessionFlags の ENCRYPT_DATA。次の SESSION_SETUP から)*/
void smb2_set_encrypt_all(int on);
/* 1 = 署名を必ず求める(NEGOTIATE の SecurityMode の SIGNING_REQUIRED)*/
void smb2_set_signing_required(int on);

/* 利用者(NTLMv2 の照合に NT ハッシュ = MD4(UTF-16LE のパスワード)を持つ)。同じ名前なら置き換える */
int  smb2_user_add(const char *name, const char *password, uint32_t uid, uint32_t gid);
void smb2_user_clear(void);

#endif /* SMB2_H */
