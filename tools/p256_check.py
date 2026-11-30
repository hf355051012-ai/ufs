#!/usr/bin/env python3
"""ECDSA P-256(src/crypto_p256.c)を Python の参照実装と OpenSSL に突き合わせる(段階 8)。

Precision で動かす(ufs をビルドした後):
    cd ~/ufs && python3 tools/p256_check.py [件数]

  1. 乱数の (d, h) と端の値(d = 1 / n-1、h = 0 / 全部 ff / n)で ufs の `p256 sign` を呼び、
     公開鍵・r・s を Python の参照実装(アフィン座標の教科書どおりの計算 + RFC 6979)と比べる。
  2. ufs の署名を OpenSSL(pkeyutl -verify)が受けること。
  3. OpenSSL の署名(k は乱数)を ufs の `p256 verify` が受け、h を 1 ビット変えると断ること。
     曲線に乗らない公開鍵・範囲外の r / s も断ること(陰性)。
  4. `p256 bench` で署名の時間と、区切った 1 回の最大を見る。
参照実装は ufs と独立に書いた(射影座標・モンゴメリを使わない)。曲線の定数は SEC 2 から。
"""
import hashlib
import hmac
import os
import secrets
import subprocess
import sys
import tempfile

P = 0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF
N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
B = 0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B
GX = 0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296
GY = 0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5


def on_curve(pt):
    x, y = pt
    return (y * y - (x * x * x - 3 * x + B)) % P == 0


def add(p1, p2):
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    (x1, y1), (x2, y2) = p1, p2
    if x1 == x2 and (y1 + y2) % P == 0:
        return None
    if p1 == p2:
        lam = (3 * x1 * x1 - 3) * pow(2 * y1, -1, P) % P
    else:
        lam = (y2 - y1) * pow(x2 - x1, -1, P) % P
    x3 = (lam * lam - x1 - x2) % P
    return (x3, (lam * (x1 - x3) - y1) % P)


def mul(k, pt):
    r = None
    for bit in bin(k)[2:]:
        r = add(r, r)
        if bit == '1':
            r = add(r, pt)
    return r


G = (GX, GY)


def b32(v):
    return v.to_bytes(32, 'big')


def rfc6979_k(d, h):
    """RFC 6979 3.2(qlen = 256、SHA-256)"""
    x = b32(d)
    h1 = b32(int.from_bytes(h, 'big') % N)
    V = b'\x01' * 32
    K = b'\x00' * 32
    K = hmac.new(K, V + b'\x00' + x + h1, hashlib.sha256).digest()
    V = hmac.new(K, V, hashlib.sha256).digest()
    K = hmac.new(K, V + b'\x01' + x + h1, hashlib.sha256).digest()
    V = hmac.new(K, V, hashlib.sha256).digest()
    while True:
        V = hmac.new(K, V, hashlib.sha256).digest()
        k = int.from_bytes(V, 'big')
        if 1 <= k < N:
            return k
        K = hmac.new(K, V + b'\x00', hashlib.sha256).digest()
        V = hmac.new(K, V, hashlib.sha256).digest()


def ref_sign(d, h):
    z = int.from_bytes(h, 'big') % N
    k = rfc6979_k(d, h)
    r = mul(k, G)[0] % N
    s = pow(k, -1, N) * (z + r * d) % N
    return r, s


def ref_verify(q, h, r, s):
    if not (1 <= r < N and 1 <= s < N) or q is None or not on_curve(q):
        return False
    z = int.from_bytes(h, 'big') % N
    w = pow(s, -1, N)
    x = add(mul(z * w % N, G), mul(r * w % N, q))
    return x is not None and x[0] % N == r


def pubhex(q):
    return '04' + b32(q[0]).hex() + b32(q[1]).hex()


def der_int(v):
    b = v.to_bytes((v.bit_length() + 7) // 8 or 1, 'big')
    if b[0] & 0x80:
        b = b'\x00' + b
    return b'\x02' + bytes([len(b)]) + b


def sig_der(r, s):
    body = der_int(r) + der_int(s)
    return b'\x30' + bytes([len(body)]) + body


def der_read_sig(der):
    assert der[0] == 0x30 and der[1] == len(der) - 2
    out, pos = [], 2
    for _ in range(2):
        assert der[pos] == 0x02
        ln = der[pos + 1]
        out.append(int.from_bytes(der[pos + 2:pos + 2 + ln], 'big'))
        pos += 2 + ln
    return out


SPKI_PREFIX = bytes.fromhex('3059301306072a8648ce3d020106082a8648ce3d030107034200')


def run_ufs(cmds):
    env = dict(os.environ, UFS_CONF_DIR='/tmp/ufs_conf', UFS_SHM_DIR='/tmp/ufs_p256_shm')
    os.makedirs('/tmp/ufs_p256_shm', exist_ok=True)
    inp = '\n'.join(cmds + ['quit']) + '\n'
    out = subprocess.run(['timeout', '-s', 'KILL', '600', './build/ufs'], input=inp, capture_output=True,
                         text=True, env=env).stdout
    lines = [ln.lstrip('> ') for ln in out.splitlines()]   # 行頭のプロンプト「> 」を落とす
    return [ln[len('p256: '):] for ln in lines if ln.startswith('p256: ')]


def openssl_verify(tmp, pub_hex, h, der):
    pk = os.path.join(tmp, 'pub.der')
    with open(pk, 'wb') as f:
        f.write(SPKI_PREFIX + bytes.fromhex(pub_hex))   # SubjectPublicKeyInfo の後ろに 04 || X || Y
    with open(os.path.join(tmp, 'h.bin'), 'wb') as f:
        f.write(h)
    with open(os.path.join(tmp, 'sig.der'), 'wb') as f:
        f.write(der)
    r = subprocess.run(['openssl', 'pkeyutl', '-verify', '-pubin', '-inkey', pk, '-keyform', 'DER',
                        '-in', os.path.join(tmp, 'h.bin'), '-sigfile', os.path.join(tmp, 'sig.der')],
                       capture_output=True, text=True)
    return 'Signature Verified Successfully' in r.stdout


def openssl_sign(tmp, d, h):
    q = mul(d, G)
    sec1 = (bytes.fromhex('30770201010420') + b32(d) + bytes.fromhex('a00a06082a8648ce3d030107a144034200') +
            bytes.fromhex(pubhex(q)))
    key = os.path.join(tmp, 'key.der')
    with open(key, 'wb') as f:
        f.write(sec1)
    with open(os.path.join(tmp, 'h.bin'), 'wb') as f:
        f.write(h)
    r = subprocess.run(['openssl', 'pkeyutl', '-sign', '-inkey', key, '-keyform', 'DER', '-in',
                        os.path.join(tmp, 'h.bin')], capture_output=True)
    assert r.returncode == 0, r.stderr
    return der_read_sig(r.stdout)


def main():
    count = int(sys.argv[1]) if len(sys.argv) > 1 else 200
    assert on_curve(G) and mul(N, G) is None, '参照実装の定数が違う'
    cases = [(1, b'\x00' * 32), (N - 1, b'\xff' * 32), (2, b32(N)), (N - 2, b32(N - 1)), (3, b32(P))]
    for _ in range(count):
        cases.append((secrets.randbelow(N - 1) + 1, secrets.token_bytes(32)))
    # 1 / 2: ufs の署名
    cmds = ['p256 sign %s %s' % (b32(d).hex(), h.hex()) for d, h in cases]
    # 3: OpenSSL の署名を ufs が検証(正しいもの・h を変えたもの)と、陰性
    vcases = []
    bad = 0
    with tempfile.TemporaryDirectory() as tmp:
        for d, h in cases[:max(20, count // 4)]:
            r, s = openssl_sign(tmp, d, h)
            q = mul(d, G)
            assert ref_verify(q, h, r, s), 'OpenSSL の署名を参照実装が受けない'
            h2 = bytes([h[0] ^ 0x01]) + h[1:]
            vcases.append((pubhex(q), h, r, s, 1))
            vcases.append((pubhex(q), h2, r, s, 0))
        q = mul(7, G)
        h = secrets.token_bytes(32)
        r, s = ref_sign(7, h)
        offcurve = '04' + b32(q[0]).hex() + b32((q[1] + 1) % P).hex()
        # 陰性 4 つ(曲線に乗らない公開鍵・r = 0・s = n・r = n)と、同じ鍵の正しい署名 1 つ
        vcases += [(offcurve, h, r, s, 0), (pubhex(q), h, 0, s, 0), (pubhex(q), h, r, N, 0),
                   (pubhex(q), h, N, s, 0), (pubhex(q), h, r, s, 1)]
        cmds += ['p256 verify %s %s %s %s' % (pq, hh.hex(), b32(rr).hex(), b32(ss).hex()) for pq, hh, rr, ss, _ in vcases]
        cmds.append('p256 bench 50')
        out = run_ufs(cmds)
        signs = [ln for ln in out if ln.startswith('sign ')]
        verifies = [ln for ln in out if ln.startswith('verify ')]
        bench = [ln for ln in out if ln.startswith('bench ')]
        if len(signs) != len(cases) or len(verifies) != len(vcases):
            print('!! ufs の出力の数が違う(sign %d / %d、verify %d / %d)' % (len(signs), len(cases), len(verifies), len(vcases)))
            for ln in out[:5]:
                print('   ', ln)
            return 1
        ossl_ok = 0
        for (d, h), ln in zip(cases, signs):
            f = ln.split()
            got = dict(zip(f[1::2], f[2::2]))
            q = mul(d, G)
            r, s = ref_sign(d, h)
            exp = {'pub': pubhex(q), 'r': b32(r).hex(), 's': b32(s).hex(), 'der': sig_der(r, s).hex(), 'self': '1', 'der_': '1'}
            if got.get('pub') != exp['pub'] or got.get('r') != exp['r'] or got.get('s') != exp['s'] or \
                    got.get('der') != exp['der'] or got.get('self') != '1' or ln.split()[-1] != '1':
                bad += 1
                if bad <= 5:
                    print('  NG sign d=%s h=%s\n     ufs %s\n     参照 pub %s r %s s %s' % (b32(d).hex(), h.hex(), ln,
                                                                                   exp['pub'], exp['r'], exp['s']))
                continue
            if openssl_verify(tmp, got['pub'], h, bytes.fromhex(got['der'])):
                ossl_ok += 1
            else:
                bad += 1
                if bad <= 5:
                    print('  NG OpenSSL が ufs の署名を受けない d=%s h=%s' % (b32(d).hex(), h.hex()))
        vbad = 0
        for (pq, hh, rr, ss, want), ln in zip(vcases, verifies):
            if ln.split()[1] != str(want):
                vbad += 1
                if vbad <= 5:
                    print('  NG verify(期待 %d): %s / pub %s r %x s %x' % (want, ln, pq[:20], rr, ss))
        bad += vbad
        nos = (len(vcases) - 5) // 2
        print('[p256] 署名 %d 件(OpenSSL が受けた %d)、検証 %d 件(OpenSSL の署名 %d・h を変えたもの %d・範囲外と曲線の外 4・正 1)、NG %d'
              % (len(cases), ossl_ok, len(vcases), nos, nos, bad))
        for ln in bench:
            print('[p256] ' + ln)
        print('[p256] %s' % ('合格' if bad == 0 else '不合格'))
        return 0 if bad == 0 else 1


if __name__ == '__main__':
    sys.exit(main())
