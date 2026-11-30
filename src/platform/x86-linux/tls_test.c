/*=================================================================
 * 段階 8(NFS の守り)の検査のコマンド。
 *   p256 sign <d> <h>                       署名し、公開鍵・r・s・DER と、自分の検証の結果を出す
 *   p256 verify <pub(65 バイト)> <h> <r> <s>  検証の結果(1 / 0)を出す
 *   p256 bench [回数]                        署名 1 回の時間と、区切った 1 回(sign_step)の最大を出す
 * 値は全部 16 進。tools/p256_check.py が Python の参照実装と OpenSSL に突き合わせる。
 *
 *   tlssrv new [badsig]    TLS 1.3 のサーバ(証明書の握手)を作る。証明書と鍵は osal_conf の tls.chain / tls.key
 *   tlssrv in <hex>        相手から来たバイト列を足す(シェルの 1 行は 512 バイトまでなので分けて送る)
 *   tlssrv go              足したものを tls13_input に食わせ、tls13_work を済むまで回す。送るもの・平文・状態を出す
 *   tlssrv send <hex>      application_data を 1 レコードにして出す
 * tools/tls_check.py が Python の ssl(OpenSSL)をメモリの上の客にして握手させる。
 * ===============================================================*/
#include "tls_test.h"
#include "crypto.h"
#include "tls13.h"
#include "osal.h"
#include "timer.h"
#include "uart.h"
#include "rpc_svc.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int hexval(int c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

/* 16 進の文字列を n バイトへ。長さが合わなければ -1 */
static int unhex(const char *s, uint8_t *out, size_t n)
{
    if (s == NULL || strlen(s) != n * 2) return -1;
    for (size_t i = 0; i < n; i++) {
        const int a = hexval(s[2 * i]), b = hexval(s[2 * i + 1]);
        if (a < 0 || b < 0) return -1;
        out[i] = (uint8_t)(a * 16 + b);
    }
    return 0;
}

static void phex(const char *label, const uint8_t *p, size_t n)
{
    uart_printf(" %s ", label);
    for (size_t i = 0; i < n; i++) uart_printf("%02x", p[i]);
}

void p256_cmd(const char *arg)
{
    char a[8][160];
    int n = sscanf(arg ? arg : "", "%7s %159s %159s %159s %159s", a[0], a[1], a[2], a[3], a[4]);
    if (n >= 3 && !strcmp(a[0], "sign")) {
        uint8_t d[32], h[32], pub[65], r[32], s[32], der[72];
        if (unhex(a[1], d, 32) || unhex(a[2], h, 32)) { uart_printf("p256: 値の形が違う\n"); return; }
        const int pk = crypto_p256_pubkey(d, pub);
        const int sg = crypto_p256_sign(d, h, r, s);
        if (pk != 0 || sg != 0) { uart_printf("p256: sign -> 失敗(pubkey %d、sign %d)\n", pk, sg); return; }
        const size_t dl = crypto_p256_sig_der(r, s, der);
        uint8_t r2[32], s2[32];
        const int back = crypto_p256_sig_from_der(der, dl, r2, s2) == 0 && !memcmp(r, r2, 32) && !memcmp(s, s2, 32);
        uart_printf("p256: sign");
        phex("pub", pub, 65);
        phex("r", r, 32);
        phex("s", s, 32);
        phex("der", der, dl);
        uart_printf(" self %d derback %d\n", crypto_p256_verify(pub, h, r, s), back);
        return;
    }
    if (n >= 5 && !strcmp(a[0], "verify")) {
        uint8_t pub[65], h[32], r[32], s[32];
        if (unhex(a[1], pub, 65) || unhex(a[2], h, 32) || unhex(a[3], r, 32) || unhex(a[4], s, 32)) {
            uart_printf("p256: 値の形が違う\n");
            return;
        }
        uart_printf("p256: verify %d\n", crypto_p256_verify(pub, h, r, s));
        return;
    }
    if (n >= 1 && !strcmp(a[0], "bench")) {
        int count = 20;
        if (n >= 2) count = atoi(a[1]);
        if (count < 1) count = 1;
        uint8_t d[32], h[32];
        memset(d, 0x5A, sizeof(d));
        memset(h, 0xA5, sizeof(h));
        static crypto_p256_sign_t c;
        uint64_t total = 0, step_max = 0, begin_max = 0, steps = 0, last_max = 0, x_max = 0, xstep_max = 0;
        unsigned x_bad = 0;
        for (int i = 0; i < count; i++) {
            h[0] = (uint8_t)i;
            const uint64_t t0 = timer_now();
            (void)crypto_p256_sign_begin(&c, d, h);
            const uint64_t ub = get_us_from(t0);
            if (ub > begin_max) begin_max = ub;
            int st;
            do {
                const uint64_t ts = timer_now();
                st = crypto_p256_sign_step(&c, 4);
                const uint64_t u = get_us_from(ts);
                if (st != 0 && u > last_max) last_max = u;
                else if (st == 0 && u > step_max) step_max = u;
                steps++;
            } while (st == 0);
            total += get_us_from(t0);
            uint8_t xo[32], xs[32] = { 9 }, xp[32] = { 9 };
            xs[0] = (uint8_t)(i | 0x40);
            const uint64_t tx = timer_now();
            (void)crypto_x25519(xo, xs, xp);
            const uint64_t ux = get_us_from(tx);
            if (ux > x_max) x_max = ux;
            /* 区切り版(crypto_x25519_step、予算 2)が同じ値を出すか、1 回の最大 */
            static crypto_x25519_ctx_t xc;
            uint8_t xo2[32];
            crypto_x25519_begin(&xc, xs, xp);
            int xs_st;
            do {
                const uint64_t t2 = timer_now();
                xs_st = crypto_x25519_step(&xc, 2, xo2);
                const uint64_t u2 = get_us_from(t2);
                if (u2 > xstep_max) xstep_max = u2;
            } while (xs_st == 0);
            if (xs_st != 1 || memcmp(xo, xo2, 32) != 0) x_bad++;
        }
        uart_printf("p256: bench %d 回: 署名 1 回 平均 %llu us、begin 最大 %llu us、sign_step(窓 4 個)最大 %llu us、"
                    "最後の sign_step 最大 %llu us、step %llu 回/署名、x25519 1 回 最大 %llu us、"
                    "x25519 区切り版(予算 2)1 回 最大 %llu us・違い %u\n",
                    count, (unsigned long long)(total / (uint64_t)count), (unsigned long long)begin_max,
                    (unsigned long long)step_max, (unsigned long long)last_max, (unsigned long long)(steps / (uint64_t)count),
                    (unsigned long long)x_max, (unsigned long long)xstep_max, x_bad);
        return;
    }
    uart_printf("p256 sign <d> <h> | verify <pub> <h> <r> <s> | bench [回数]\n");
}

/* ---- tlssrv(証明書の握手を Python の ssl と)---- */
static tls13_t      s_t;
static tls13_cert_t s_cert;
static uint8_t      s_chain[8192];
static uint8_t      s_in[65536];
static size_t       s_inlen;
static uint8_t      s_out[65536];
static uint8_t      s_app[65536];

/* 鍵の行は溜めて、時間を測り終えてから出す(出力の管の待ちを測らない)*/
static char     s_klog[8][200];
static unsigned s_nklog;
static void keylog_keep(void *arg, const char *line)
{
    (void)arg;
    if (s_nklog < 8) { snprintf(s_klog[s_nklog], sizeof(s_klog[0]), "%s", line); s_nklog++; }
}

/* DER の SEQUENCE 1 個の長さ(頭を含む)。形が違えば 0 */
static size_t der_seq_len(const uint8_t *p, size_t n)
{
    if (n < 2 || p[0] != 0x30) return 0;
    if (p[1] < 0x80) return 2u + p[1];
    const unsigned k = p[1] & 0x7Fu;
    if (k == 0 || k > 2 || n < 2u + k) return 0;
    size_t len = 0;
    for (unsigned i = 0; i < k; i++) len = (len << 8) | p[2 + i];
    return 2u + k + len;
}

/* osal_conf の tls.chain(DER の証明書を葉から並べたもの)と tls.key(P-256 の d、32 バイト)を読む */
static int cert_load(tls13_cert_t *c)
{
    size_t kl = sizeof(c->key), cl = sizeof(s_chain);
    if (osal_conf_get("tls.key", c->key, &kl) != 0 || kl != 32) return -1;
    if (osal_conf_get("tls.chain", s_chain, &cl) != 0) return -2;
    c->chain = s_chain;
    c->n = 0;
    for (size_t off = 0; off < cl;) {
        const size_t l = der_seq_len(s_chain + off, cl - off);
        if (l == 0 || off + l > cl || l > 0xFFFFu || c->n >= TLS13_CERTS_MAX) return -3;
        c->lens[c->n++] = (uint16_t)l;
        off += l;
    }
    return c->n ? 0 : -3;
}

static void print_hex_line(const char *label, const uint8_t *p, size_t n)
{
    uart_printf("tlssrv: %s ", label);
    for (size_t i = 0; i < n; i++) uart_printf("%02x", p[i]);
    uart_printf("\n");
}

void tlssrv_cmd(const char *arg)
{
    char w[16] = "", rest[600] = "";
    (void)sscanf(arg ? arg : "", "%15s %599s", w, rest);
    if (!strcmp(w, "new")) {
        const int lr = cert_load(&s_cert);
        if (lr != 0) { uart_printf("tlssrv: 証明書 / 鍵を読めない(%d)\n", lr); return; }
        tls13_server_init(&s_t, NULL, 0);
        tls13_server_set_cert(&s_t, &s_cert);
        s_t.keylog = keylog_keep;
        s_nklog = 0;
        s_t.test_bad_sig = !strcmp(rest, "badsig");
        s_inlen = 0;
        uart_printf("tlssrv: new 証明書 %u 枚%s\n", s_cert.n, s_t.test_bad_sig ? "(陰性対照: 署名を壊す)" : "");
        uart_printf("tlssrv: end\n");
        return;
    }
    if (!strcmp(w, "in")) {
        const size_t n = strlen(rest) / 2;
        if (s_inlen + n > sizeof(s_in) || unhex(rest, s_in + s_inlen, n) != 0) { uart_printf("tlssrv: in の形が違う\n"); return; }
        s_inlen += n;
        return;
    }
    if (!strcmp(w, "go")) {
        size_t outlen = 0, applen = 0;
        const uint64_t t0 = timer_now();
        int rc = tls13_input(&s_t, s_in, s_inlen, s_out, sizeof(s_out), &outlen, s_app, sizeof(s_app), &applen);
        const uint64_t uin = get_us_from(t0);
        s_inlen = 0;
        uint64_t wmax = 0;
        unsigned works = 0;
        while (rc == 0 && tls13_busy(&s_t)) {
            const uint64_t tw = timer_now();
            rc = tls13_work(&s_t, s_out, sizeof(s_out), &outlen);
            const uint64_t u = get_us_from(tw);
            if (u > wmax) wmax = u;
            works++;
        }
        for (unsigned i = 0; i < s_nklog; i++) uart_printf("tlssrv: keylog %s\n", s_klog[i]);
        s_nklog = 0;
        if (outlen) print_hex_line("out", s_out, outlen);
        if (applen) print_hex_line("app", s_app, applen);
        uart_printf("tlssrv: state %d rc %d input %llu us work %u 回 最大 %llu us suite %s group %s why %s\n", (int)s_t.state, rc,
                    (unsigned long long)uin, works, (unsigned long long)wmax, tls13_suite_name(s_t.suite),
                    tls13_group_name(s_t.group), s_t.why ? s_t.why : "-");
        uart_printf("tlssrv: end\n");
        return;
    }
    if (!strcmp(w, "send")) {
        uint8_t m[256];
        const size_t n = strlen(rest) / 2;
        if (n > sizeof(m) || unhex(rest, m, n) != 0) { uart_printf("tlssrv: send の形が違う\n"); return; }
        const size_t r = tls13_seal(&s_t, m, n, s_out);
        if (r) print_hex_line("out", s_out, r);
        uart_printf("tlssrv: end\n");
        return;
    }
    uart_printf("tlssrv new [badsig] | in <hex> | go | send <hex>\n");
}

/* ---- nfs tls(RPC-with-TLS をつなぐ。段階 8)----
 *   nfs tls on              osal_conf の tls.chain / tls.key を読み、AUTH_TLS に STARTTLS で答えるようにする
 *   nfs tls off             切る(以後の新しい問い合わせだけ)
 *   nfs tls keylog <file>   握手の秘密を SSLKEYLOGFILE の形でファイルへ足す(tshark の tls.keylog_file)。off で止める
 *   nfs tls                 数を出す */
static tls13_cert_t s_nfs_cert;
static FILE        *s_keylog_fp;

static void keylog_file(void *arg, const char *line)
{
    (void)arg;
    if (s_keylog_fp == NULL) return;
    fprintf(s_keylog_fp, "%s\n", line);
    fflush(s_keylog_fp);
}

void tls_nfs_cmd(const char *a2, const char *a3)
{
    if (!strcmp(a2, "on")) {
        const int r = cert_load(&s_nfs_cert);
        if (r != 0) { uart_printf("nfs: tls: 証明書 / 鍵を読めない(%d。UFS_CONF_DIR の tls.chain / tls.key)\n", r); return; }
        rpc_svc_tls_set(&s_nfs_cert, keylog_file, NULL);
        uart_printf("nfs: tls on(証明書 %u 枚、鍵の書き出し %s)\n", s_nfs_cert.n, s_keylog_fp ? "あり" : "なし");
        return;
    }
    if (!strcmp(a2, "off")) {
        rpc_svc_tls_set(NULL, NULL, NULL);
        uart_printf("nfs: tls off\n");
        return;
    }
    if (!strcmp(a2, "keylog")) {
        if (s_keylog_fp) { fclose(s_keylog_fp); s_keylog_fp = NULL; }
        if (a3[0] && strcmp(a3, "off") != 0) {
            s_keylog_fp = fopen(a3, "a");
            if (s_keylog_fp == NULL) { uart_printf("nfs: tls keylog: %s を開けない\n", a3); return; }
        }
        uart_printf("nfs: tls keylog %s\n", s_keylog_fp ? a3 : "off");
        return;
    }
    rpc_svc_tls_show();
}
