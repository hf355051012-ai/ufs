/*=================================================================
 * 段階 17.2 の自己検査: エクスポート 4,096 個・共有 4,096 個の表と、ファイルハンドルの検査値。
 * 陽性 = 書き換えたハンドルが全部落ちること。陰性対照 = 検査値を見ない指定では、同じ書き換えの一部が通ること(試験が見ている)。
 * ===============================================================*/
#include <stdio.h>
#include <string.h>
#include "share_test.h"
#include "nfs_export.h"
#include "smb_share.h"
#include "uart.h"
#include "timer.h"

static int s_ng;
static void rep(const char *what, int ok, const char *d)
{
    if (!ok) s_ng++;
    uart_printf("[%s] %s%s%s\n", ok ? "OK" : "NG", what, d ? ": " : "", d ? d : "");
}
static double ns_of(uint64_t t, uint32_t n) { return (double)t * 1e9 / (double)timer_freq() / n; }

/* 1 ビットずつ変えたハンドルのうち通ったものの数 */
static uint32_t flip_pass(const uint8_t *fh)
{
    uint32_t pass = 0;
    for (uint32_t b = 0; b < NFS_FH_SIZE * 8u; b++) {
        uint8_t t[NFS_FH_SIZE];
        const nfs_export_t *x = NULL;
        vfs_fh_t v;
        memcpy(t, fh, sizeof(t));
        t[b / 8u] ^= (uint8_t)(1u << (b % 8u));
        pass += nfs_fh_decode(t, sizeof(t), &x, &v) == 0;
    }
    return pass;
}

int share_test_run(vfs_fs_t fs)
{
    char d[200], p[64];
    vfs_fh_t root, a, b;
    s_ng = 0;
    if (share_walk(fs, "/", 0, &root) != 0 || share_walk(fs, "/sht/a", 1, &a) != 0 || share_walk(fs, "/sht/b", 1, &b) != 0) {
        rep("ディレクトリを作る", 0, NULL);
        return s_ng;
    }
    const uint32_t before = nfs_export_count(), sbefore = smb_share_count();
    /* 表を一杯にする */
    uint32_t n = 0, sn = 0;
    uint64_t t0 = timer_now();
    for (;; n++) { snprintf(p, sizeof(p), "/t%05u", n); if (nfs_export_add(p, fs, n & 1u ? &a : &b) < 0) break; }
    const double add = ns_of(timer_now() - t0, n + 1u);
    for (;; sn++) { snprintf(p, sizeof(p), "Share%05u", sn); if (smb_share_add(p, fs, &a) < 0) break; }
    snprintf(d, sizeof(d), "エクスポート %u + %u、共有 %u + %u、足す %.0f ns", before, n, sbefore, sn, add);
    rep("上限まで足せて、次は断る", before + n == NFS_EXPORTS && sbefore + sn == SMB_SHARES, d);
    /* 引く */
    uint32_t bad = 0;
    t0 = timer_now();
    for (uint32_t i = 0; i < n; i++) {
        snprintf(p, sizeof(p), "/t%05u", i);
        const nfs_export_t *x = nfs_export_find(p);
        bad += x == NULL || strcmp(x->path, p) != 0 || x->root.ino != (i & 1u ? a.ino : b.ino);
    }
    const double f1 = ns_of(timer_now() - t0, n);
    t0 = timer_now();
    for (uint32_t i = 0; i < sn; i++) {
        snprintf(p, sizeof(p), "sHARE%05u", i);
        const smb_share_t *s = smb_share_get(smb_share_find(p));
        bad += s == NULL || strcasecmp(s->name, p) != 0;
    }
    const double f2 = ns_of(timer_now() - t0, sn);
    snprintf(d, sizeof(d), "NFS %.0f ns、SMB %.0f ns(snprintf を含む)", f1, f2);
    rep("名前で全部引ける(SMB は大小文字を区別しない)", bad == 0, d);
    rep("無い名前・同じ名前を断る", nfs_export_find("/t99999") == NULL && nfs_export_find("/T00001") == NULL && smb_share_find("share99999") < 0 &&
        nfs_export_add("/t00001", fs, &a) < 0 && smb_share_add("SHARE00001", fs, &a) < 0, NULL);
    uint32_t seen = 0, last = 0, ord = 1;
    for (uint32_t id = 0; (id = nfs_export_next(id)) != 0; seen++) { if (id <= last) ord = 0; last = id; }
    rep("番号の順に全部たどれる", seen == NFS_EXPORTS && ord && last == NFS_EXPORTS, NULL);
    /* 消して足す: 番号は使い回すが、前のハンドルは通らない */
    const nfs_export_t *xa = nfs_export_find("/t00001"), *xa2 = nfs_export_find("/t00003"), *xb = nfs_export_find("/t00002"), *x;
    uint8_t fa[NFS_FH_SIZE], t[NFS_FH_SIZE];
    vfs_fh_t v;
    nfs_fh_encode(fa, xa, &a);
    rep("ハンドルの往復", nfs_fh_decode(fa, sizeof(fa), &x, &v) == 0 && x == xa && v.ino == a.ino && v.gen == a.gen && v.fsid == a.fsid, NULL);
    t0 = timer_now();
    for (uint32_t i = 0; i < 100000u; i++) nfs_fh_encode(t, xa, &a);
    const double te = ns_of(timer_now() - t0, 100000u);
    t0 = timer_now();
    for (uint32_t i = 0; i < 100000u; i++) bad += nfs_fh_decode(t, sizeof(t), &x, &v) != 0;
    snprintf(d, sizeof(d), "作る %.0f ns、確かめる %.0f ns", te, ns_of(timer_now() - t0, 100000u));
    rep("ハンドルの検査値の速さ", bad == 0, d);
    const uint32_t fp = flip_pass(fa);
    snprintf(d, sizeof(d), "通ったもの %u / %u", fp, NFS_FH_SIZE * 8u);
    rep("どの 1 ビットを変えても通らない", fp == 0, d);
    /* 外を指すハンドル: 根の外の inode、別の根のエクスポートの番号に付け替え */
    uint8_t out[NFS_FH_SIZE], sw[NFS_FH_SIZE];
    memcpy(out, fa, sizeof(out));
    for (int i = 0; i < 8; i++) { out[16 + i] = (uint8_t)(root.ino >> (56 - 8 * i)); out[24 + i] = (uint8_t)(root.gen >> (56 - 8 * i)); }
    memcpy(sw, fa, sizeof(sw));
    sw[6] = (uint8_t)(xb->id >> 8); sw[7] = (uint8_t)xb->id;
    const int o1 = nfs_fh_decode(out, sizeof(out), &x, &v), o2 = nfs_fh_decode(sw, sizeof(sw), &x, &v);
    rep("外の inode・別のエクスポートの番号に変えたハンドルは STALE", o1 == -2 && o2 == -2, NULL);
    g_nfs_test_fh_nomac = 1;
    const int n1 = nfs_fh_decode(out, sizeof(out), &x, &v), n2 = nfs_fh_decode(sw, sizeof(sw), &x, &v);
    const uint32_t nf = flip_pass(fa);
    g_nfs_test_fh_nomac = 0;
    snprintf(d, sizeof(d), "1 ビットの変更で通ったもの %u", nf);
    rep("陰性対照: 検査値を見なければ、どちらも通る", n1 == 0 && n2 == 0 && nf > 64u, d);
    /* 違う根で番号を使い回す / 同じ根で足し直す */
    const uint32_t ida = xa->id, ida2 = xa2->id;
    uint8_t fa2[NFS_FH_SIZE];
    nfs_fh_encode(fa2, xa2, &a);
    const uint32_t g0 = xa->gen;
    (void)nfs_export_del(ida); (void)nfs_export_del(ida2);
    const int gone = nfs_fh_decode(fa, sizeof(fa), &x, &v);
    const int r1 = nfs_export_add_at(ida, "/reuse1", fs, &b), r2 = nfs_export_add_at(ida2, "/reuse2", fs, &a);
    rep("消したエクスポートのハンドルは STALE。別の根で番号を使い回しても STALE、同じ根なら通る",
        gone == -2 && r1 == (int)ida && r2 == (int)ida2 && nfs_fh_decode(fa, sizeof(fa), &x, &v) == -2 && nfs_fh_decode(fa2, sizeof(fa2), &x, &v) == 0, NULL);
    rep("足した回で、使い回された番号を見分ける", nfs_export_get_gen(ida, g0) == NULL && nfs_export_get_gen(ida, nfs_export_get(ida)->gen) != NULL, NULL);
    /* 元へ戻す */
    for (uint32_t id = 0; (id = nfs_export_next(id)) != 0;) { x = nfs_export_get(id); if (x->path[1] == 't' || !strncmp(x->path, "/reuse", 6)) (void)nfs_export_del(id); }
    for (uint32_t i = 0; i < sn; i++) { snprintf(p, sizeof(p), "Share%05u", i); (void)smb_share_del(smb_share_find(p)); }
    /* 消した後も鎖が壊れていない(全部を作り直して、引いて、消す。順をずらす)*/
    bad = 0;
    for (int round = 0; round < 3; round++) {
        for (uint32_t i = 0; i < 3000u; i++) { snprintf(p, sizeof(p), "/t%05u", (i * 7u + (uint32_t)round * 911u) % 5000u); bad += nfs_export_add(p, fs, &a) < 0; bad += smb_share_add(p + 1, fs, &a) < 0; }
        for (uint32_t i = 0; i < 3000u; i++) {
            snprintf(p, sizeof(p), "/t%05u", (i * 7u + (uint32_t)round * 911u) % 5000u);
            x = nfs_export_find(p);
            bad += x == NULL || nfs_export_del(x->id) != 0 || nfs_export_find(p) != NULL;
            bad += smb_share_del(smb_share_find(p + 1)) != 0 || smb_share_find(p + 1) >= 0;
        }
    }
    snprintf(d, sizeof(d), "残り %u・%u、誤り %u", nfs_export_count(), smb_share_count(), bad);
    rep("足す・引く・消すを繰り返しても壊れない", bad == 0 && nfs_export_count() == before && smb_share_count() == sbefore, d);
    uart_printf("sharetest: NG %d\n", s_ng);
    return s_ng;
}
