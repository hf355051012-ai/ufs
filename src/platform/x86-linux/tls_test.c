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
 *   nfs tls peek 0|1        受信の暗号文をリングを指したまま復号する(段階 10、既定 1。0 = 写してから)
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
    if (!strcmp(a2, "peek")) {   /* 段階 10: 受信の暗号文をリングを指したまま復号する(0 = 前の形で写してから)*/
        if (a3[0]) rpc_svc_set_tls_peek((uint32_t)strtoul(a3, NULL, 0));
        uart_printf("nfs: tls peek %u\n", rpc_svc_tls_peek());
        return;
    }
    rpc_svc_tls_show();
}

/*=================================================================
 * 段階 9(SMB)の暗号部品の検算。tools/smbcrypto_check.py が OpenSSL / Python の cryptography と突き合わせる。
 *   smbcrypto md4 <hex>                          MD4
 *   smbcrypto rc4 <key> <hex>                    RC4
 *   smbcrypto cmac <key> <hex>                   AES-CMAC(鍵 16 / 32 バイト)
 *   smbcrypto cmacgen <key> <長さ> <種> <区切り>  m[i] = (i*167 + 種*13 + (i>>8)) & 0xff を区切りごとに update
 *   smbcrypto kdf <key> <label> <context> <出力の長さ>  SP800-108(HMAC-SHA256)
 *   smbcrypto bench                              64 KiB の CMAC の時間
 * 空の値は "-" と書く。
 * ===============================================================*/
static int unhex_var(const char *s, uint8_t *out, size_t cap, size_t *n)
{
    if (s == NULL) return -1;
    if (!strcmp(s, "-")) { *n = 0; return 0; }
    const size_t l = strlen(s);
    if ((l & 1u) || l / 2u > cap) return -1;
    *n = l / 2u;
    return unhex(s, out, *n);
}

void smbcrypto_cmd(const char *arg)
{
    char buf[512];
    char *a[6] = { 0 };
    int na = 0;
    snprintf(buf, sizeof(buf), "%s", arg ? arg : "");
    for (char *t = strtok(buf, " "); t && na < 6; t = strtok(NULL, " ")) a[na++] = t;
    static uint8_t k[64], m[256], c2[256], o[256];
    size_t kl = 0, ml = 0, cl = 0;
    if (na == 2 && !strcmp(a[0], "md4") && !unhex_var(a[1], m, sizeof(m), &ml)) {
        crypto_md4(m, ml, o);
        uart_printf("smbcrypto:"); phex("out", o, 16); uart_printf("\n");
    } else if (na == 3 && !strcmp(a[0], "rc4") && !unhex_var(a[1], k, sizeof(k), &kl) && kl > 0 &&
               !unhex_var(a[2], m, sizeof(m), &ml)) {
        crypto_rc4(k, kl, m, o, ml);
        uart_printf("smbcrypto:"); phex("out", o, ml); uart_printf("\n");
    } else if (na == 3 && !strcmp(a[0], "cmac") && !unhex_var(a[1], k, sizeof(k), &kl) &&
               !unhex_var(a[2], m, sizeof(m), &ml)) {
        static crypto_aescmac_t c;
        if (crypto_aescmac_init(&c, k, kl) != 0) { uart_printf("smbcrypto: 鍵の長さが違う\n"); return; }
        crypto_aescmac_update(&c, m, ml);
        crypto_aescmac_final(&c, o);
        uart_printf("smbcrypto:"); phex("out", o, 16); uart_printf("\n");
    } else if (na == 5 && !strcmp(a[0], "cmacgen") && !unhex_var(a[1], k, sizeof(k), &kl)) {
        static crypto_aescmac_t c;
        static uint8_t big[1u << 20];
        const size_t len = strtoul(a[2], NULL, 0), seed = strtoul(a[3], NULL, 0);
        size_t chunk = strtoul(a[4], NULL, 0);
        if (len > sizeof(big) || chunk == 0) { uart_printf("smbcrypto: 長さが違う\n"); return; }
        if (crypto_aescmac_init(&c, k, kl) != 0) { uart_printf("smbcrypto: 鍵の長さが違う\n"); return; }
        for (size_t i = 0; i < len; i++) big[i] = (uint8_t)((i * 167u + seed * 13u + (i >> 8)) & 0xffu);
        /* 区切りを少しずつ変えて(chunk, chunk+1, ...)半端な位置を通す */
        size_t off = 0, step = chunk;
        while (off < len) {
            const size_t n = (len - off < step) ? len - off : step;
            crypto_aescmac_update(&c, big + off, n);
            off += n;
            step = (step % chunk) + 1u + (chunk > 1u ? chunk / 2u : 0u);
        }
        crypto_aescmac_final(&c, o);
        uart_printf("smbcrypto:"); phex("out", o, 16); uart_printf("\n");
    } else if (na == 5 && !strcmp(a[0], "kdf") && !unhex_var(a[1], k, sizeof(k), &kl) &&
               !unhex_var(a[2], m, sizeof(m), &ml) && !unhex_var(a[3], c2, sizeof(c2), &cl)) {
        const size_t ol = strtoul(a[4], NULL, 0);
        if (crypto_kdf_ctr_hmac256(k, kl, m, ml, c2, cl, o, ol) != 0) { uart_printf("smbcrypto: kdf 失敗\n"); return; }
        uart_printf("smbcrypto:"); phex("out", o, ol); uart_printf("\n");
    } else if (na == 5 && !strcmp(a[0], "gcmstep") && !unhex_var(a[1], k, sizeof(k), &kl)) {
        /* gcmstep <key> <長さ> <種> <区切り>: m[i] は cmacgen と同じ。IV = 0..11、AAD = "aad" を区切って seal / open し、
         * 暗号文の SHA-256 とタグ、一度に計算した版との一致、区切って開けたかを出す */
        static crypto_aesgcm_t g;
        static crypto_aesgcm_st_t st;
        static uint8_t big[1u << 20], ct1[1u << 20], ct2[1u << 20], back[1u << 20];
        const size_t len = strtoul(a[2], NULL, 0), seed = strtoul(a[3], NULL, 0);
        size_t chunk = strtoul(a[4], NULL, 0);
        if (len > sizeof(big) || chunk == 0 || crypto_aesgcm_init(&g, k, kl) != 0) { uart_printf("smbcrypto: 値が違う\n"); return; }
        for (size_t i = 0; i < len; i++) big[i] = (uint8_t)((i * 167u + seed * 13u + (i >> 8)) & 0xffu);
        uint8_t iv[12], t1[16], t2[16], h[32];
        for (unsigned i = 0; i < 12; i++) iv[i] = (uint8_t)i;
        crypto_aesgcm_seal(&g, iv, "aad", 3, big, len, ct1, t1);
        crypto_aesgcm_seal_begin(&st, &g, iv, "aad", 3);
        size_t off = 0;
        while (len - off > chunk) {
            const size_t n = chunk & ~(size_t)127u;
            if (n == 0) break;
            crypto_aesgcm_seal_update(&st, &g, big + off, ct2 + off, n);
            off += n;
        }
        crypto_aesgcm_seal_final(&st, &g, big + off, ct2 + off, len - off, t2);
        crypto_aesgcm_open_begin(&st, &g, iv, "aad", 3);
        off = 0;
        while (len - off > chunk) {
            const size_t n = chunk & ~(size_t)127u;
            if (n == 0) break;
            crypto_aesgcm_open_update(&st, &g, ct2 + off, back + off, n);
            off += n;
        }
        const int okopen = crypto_aesgcm_open_final(&st, &g, ct2 + off, back + off, len - off, t2) == 0 && !memcmp(back, big, len);
        crypto_hash(CRYPTO_SHA256, ct2, len, h);
        /* その場で開く(段階 10: SMB の大きい要求は借りた置き場の上で解く)*/
        memcpy(back, ct2, len);
        crypto_aesgcm_open_begin(&st, &g, iv, "aad", 3);
        off = 0;
        while (len - off > chunk) {
            const size_t n = chunk & ~(size_t)127u;
            if (n == 0) break;
            crypto_aesgcm_open_update(&st, &g, back + off, back + off, n);
            off += n;
        }
        const int okinplace = crypto_aesgcm_open_final(&st, &g, back + off, back + off, len - off, t2) == 0 && !memcmp(back, big, len);
        uart_printf("smbcrypto:"); phex("out", h, 32); phex("tag", t2, 16);
        uart_printf(" same %d open %d inplace %d\n", !memcmp(ct1, ct2, len) && !memcmp(t1, t2, 16), okopen, okinplace);
    } else if (na == 5 && !strcmp(a[0], "ccmstep") && !unhex_var(a[1], k, sizeof(k), &kl)) {
        /* ccmstep <key> <長さ> <種> <区切り>: m[i] は cmacgen と同じ。nonce = 0..10(11 バイト)、AAD = 0x20..0x3f(32 バイト)で
         * 区切って seal / open し、暗号文の SHA-256 とタグ、区切って開けたかを出す */
        static crypto_aesgcm_t g;
        static crypto_aesccm_st_t st;
        static uint8_t big[1u << 20], ct[1u << 20], back[1u << 20];
        const size_t len = strtoul(a[2], NULL, 0), seed = strtoul(a[3], NULL, 0);
        size_t chunk = strtoul(a[4], NULL, 0);
        if (len > sizeof(big) || chunk == 0 || crypto_aesgcm_init(&g, k, kl) != 0) { uart_printf("smbcrypto: 値が違う\n"); return; }
        for (size_t i = 0; i < len; i++) big[i] = (uint8_t)((i * 167u + seed * 13u + (i >> 8)) & 0xffu);
        uint8_t nonce[11], aad[32], t[16], h[32];
        for (unsigned i = 0; i < 11; i++) nonce[i] = (uint8_t)i;
        for (unsigned i = 0; i < 32; i++) aad[i] = (uint8_t)(0x20u + i);
        crypto_aesccm_begin(&st, &g, nonce, 11, aad, 32, len);
        size_t off = 0;
        while (len - off > chunk) {
            const size_t n = chunk & ~(size_t)15u;
            if (n == 0) break;
            crypto_aesccm_seal_update(&st, &g, big + off, ct + off, n);
            off += n;
        }
        crypto_aesccm_seal_final(&st, &g, big + off, ct + off, len - off, t);
        crypto_aesccm_begin(&st, &g, nonce, 11, aad, 32, len);
        off = 0;
        while (len - off > chunk) {
            const size_t n = chunk & ~(size_t)15u;
            if (n == 0) break;
            crypto_aesccm_open_update(&st, &g, ct + off, back + off, n);
            off += n;
        }
        const int okopen = crypto_aesccm_open_final(&st, &g, ct + off, back + off, len - off, t) == 0 && !memcmp(back, big, len);
        crypto_hash(CRYPTO_SHA256, ct, len, h);
        uart_printf("smbcrypto:"); phex("out", h, 32); phex("tag", t, 16);
        uart_printf(" open %d\n", okopen);
    } else if (na == 5 && !strcmp(a[0], "gmacstep") && !unhex_var(a[1], k, sizeof(k), &kl)) {
        /* gmacstep <key> <長さ> <種> <区切り>: m[i] は cmacgen と同じ。IV = 0..11 で m 全部を AAD にした GMAC を区切って計算し、
         * タグと、一度に計算した版(平文 0 の GCM)との一致を出す */
        static crypto_aesgcm_t g;
        static crypto_aesgcm_st_t st;
        static uint8_t big[1u << 20];
        const size_t len = strtoul(a[2], NULL, 0), seed = strtoul(a[3], NULL, 0);
        size_t chunk = strtoul(a[4], NULL, 0);
        if (len > sizeof(big) || chunk == 0 || crypto_aesgcm_init(&g, k, kl) != 0) { uart_printf("smbcrypto: 値が違う\n"); return; }
        for (size_t i = 0; i < len; i++) big[i] = (uint8_t)((i * 167u + seed * 13u + (i >> 8)) & 0xffu);
        uint8_t iv[12], t1[16], t2[16];
        for (unsigned i = 0; i < 12; i++) iv[i] = (uint8_t)i;
        crypto_aesgcm_seal(&g, iv, big, len, NULL, 0, NULL, t1);
        crypto_aesgmac_begin(&st, &g, iv);
        size_t off = 0;
        while (len - off > chunk) {
            const size_t n = chunk & ~(size_t)15u;
            if (n == 0) break;
            crypto_aesgmac_update(&st, &g, big + off, n);
            off += n;
        }
        crypto_aesgmac_final(&st, &g, big + off, len - off, t2);
        uart_printf("smbcrypto:"); phex("out", t2, 16);
        uart_printf(" same %d\n", !memcmp(t1, t2, 16));
    } else if (na == 1 && !strcmp(a[0], "bench")) {
        static crypto_aescmac_t c;
        static uint8_t big[65536];
        memset(k, 0x11, 16);
        crypto_aescmac_init(&c, k, 16);
        uint64_t best = ~0ull;
        for (int r = 0; r < 50; r++) {
            const uint64_t t0 = timer_now();
            crypto_aescmac_update(&c, big, sizeof(big));
            crypto_aescmac_final(&c, o);
            const uint64_t d = get_ns_from(t0);
            if (d < best) best = d;
        }
        uart_printf("smbcrypto: bench cmac 64KiB 最短 %llu us(%llu MB/s)\n", (unsigned long long)(best / 1000u),
                    (unsigned long long)(65536ull * 1000ull / (best ? best : 1u)));
    } else {
        uart_printf("smbcrypto md4 <hex> | rc4 <key> <hex> | cmac <key> <hex> | cmacgen <key> <len> <seed> <chunk> | "
                    "kdf <key> <label> <ctx> <olen> | bench\n");
    }
}
