#ifndef NLM_H
#define NLM_H
/*=================================================================
 * NFSv3 のロック: NLM(プログラム 100021、版 1 / 3 / 4)と NSM(100024、版 1)のサーバ(段階 4)。
 *
 * NLM の手続き(Open Group XNFS / RFC 1813 付録 II):
 *   NULL / TEST / LOCK / CANCEL / UNLOCK / GRANTED(客の側の手続き。DENIED で答える)、
 *   TEST_MSG〜GRANTED_MSG(結果は *_RES の呼び出しで客の lockd へ返す)、TEST_RES〜GRANTED_RES(受けるだけ。
 *   GRANTED_RES は知らせの答えとして扱う)、SHARE / UNSHARE / NM_LOCK / FREE_ALL(版 3 / 4)。16〜19 は GARBAGE_ARGS。
 *   版 1 / 3 は範囲が 32 ビットで、結果の 5 以上は DENIED / DENIED_NOLOCKS に丸める(knfsd の cast_status)。版 2 は無い。
 *   範囲が loff_t に入らなければ FBIG。ハンドルは古ければ STALE_FH、形が違えば FAILED(knfsd と同じ)。
 *   grace の判定は TEST / LOCK は客・ファイル・範囲を揃えた後、CANCEL / UNLOCK / SHARE / UNSHARE は先(knfsd と同じ順)。
 * ロックの本体は VFS の範囲ロック(vfs_lock.h)。持ち主 = (客, svid)(knfsd の nlm_lockowner と同じ。oh は見ない)。
 * 客 = (caller_name, 接続元のアドレス)。待つロック(block)は表に積み、外れたら置いて GRANTED で客に知らせる
 * (答えが無ければ 10 秒ごとに知らせ直す)。
 * grace: `nlm restart`(サーバの再起動の模擬)でロックを全部捨て、NSM の状態を 2 進め、grace に入り、ロックを
 * 取ったことのある客の statd へ SM_NOTIFY を送る。grace の間は reclaim のついた LOCK / SHARE だけを受け、ほかは
 * DENIED_GRACE_PERIOD(TEST / CANCEL / UNLOCK / UNSHARE も。knfsd と同じ)。grace の外の reclaim の LOCK も同じく断る
 * (SHARE の reclaim は grace の外でも普通に扱う。knfsd と同じ)。
 * TEST の答えの持ち主の svid は持ち主の svid(規格どおり。knfsd は lockd の pid を返す)。書きの TEST は相手の
 * 読みのロックとも衝突する(POSIX の F_GETLK どおり。knfsd は GRANTED と答える)。この 2 つは knfsd に合わせない。
 * NSM: 客の statd からの SM_NOTIFY(客が再起動した)を受け、mon_name が caller_name か、客のアドレスの文字列と
 * 同じ客のロック・待ち・共有を全部外す。SM_STAT は
 * STAT_FAIL と自分の状態、SM_MON / SM_UNMON / SM_UNMON_ALL / SM_SIMU_CRASH は外からは受けない(Linux の statd と同じ形)。
 * 誰を見張るかの記録は安定記憶(段階 6)。ロック・待ち・共有を何も持たない客は 60 秒使われなければ片付け、記録も消す
 * (段階 10。knfsd の nlm_gc_hosts と同じ考え。客が入れ替わっても表を使い切らない)。
 *
 * freestanding(klib / osal / job / rpc / rpc_clnt / vfs_lock / nfs_export)。
 * ===============================================================*/
#include <stdint.h>
#include "netaddr.h"

#define NLM_PROG   100021u
#define NSM_PROG   100024u
#define NLM_PORT   4045u          /* NLM と NSM を同じポートで(rpcbind が両方を指す)*/

/* 段階 10、PLAN.md 7.1 の区切り D: 1,024 台の客 + 余り(NFSv4 の client と同じ 1,088)。待ち・共有も客の数に合わせた。
 * 表は鎖とビット表で引く(nlm4.c の頭の説明)。何も持たない客の欄は 60 秒使われなければ片付け、NSM の記録も消す */
#define NLM_HOSTS  1088u
#define NLM_WAITS  1088u
#define NLM_SHARES 1088u
#define NLM_NAME_MAX 255u         /* 覚える caller_name の長さ(引数は LM_MAXSTRLEN = 1024 まで受ける)*/
#define NLM_OH_MAX 64u            /* 覚える oh の長さ */
#define NLM_GRACE_S_DEFAULT 90u

int  nlm_init(void);
/* サーバの再起動の模擬: ロック・待ち・共有を全部捨て、状態を進めて grace に入り、SM_NOTIFY を送る */
void nlm_restart(void);
/* 起動したとき(段階 6): 安定記憶から NSM の状態番号と見張っていた客を読み、状態番号を進めて書き、記録にある客へ
 * SM_NOTIFY を送って grace に入る(客が無ければ grace に入らない)。fresh なら記録を捨ててから */
void nlm_boot(int fresh);
void nlm_reboot(void);   /* 段階 12: プロトコルを像へ戻した後の立て直し */
uint32_t nlm_boot_hosts(void);   /* 起動で SM_NOTIFY を送った客の数(NFSv4 が grace を早く終えてよいかに使う)*/
void nlm_set_grace(uint32_t sec);
/* 段階 13.4(デュアルコントローラの引き継ぎ): 相手側の安定記憶の NSM の区画のコピー area から、客が繋いでいた自分のアドレスが ip
 * (ネットワークの順のバイトではなく a.b.c.d を上位から詰めた値)の記録を取り込み、自分の記録にも書く。状態番号は相手側の
 * 番号より進めたものを送る。notify = 1 なら grace に入って SM_NOTIFY を送る(0 なら nlm_notify_ip を後で呼ぶ)。取り込んだ客の数を返す */
uint32_t nlm_takeover(const void *area, uint32_t size, uint32_t ip, int notify);
uint32_t nlm_notify_ip(uint32_t ip);
/* 段階 13.4: アドレス ip に繋いでいた客を全部片付ける(ロック・待ち・共有を外し、記録も消す。IP を相手側へ返すとき)*/
uint32_t nlm_release_ip(uint32_t ip);
/* 段階 13.4: 起動で記録の客へ SM_NOTIFY を送らない(戻る側。IP を返してもらってから nlm_takeover で送る)*/
void nlm_set_rejoin(int on);
int  nlm_in_grace(void);
void nlm_show(void);
void nlm_stat_clear(void);
/* 試験用: 全部捨てる(状態・grace は変えない)*/
void nlm_clear(void);

#endif /* NLM_H */
