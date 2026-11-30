#!/usr/bin/env python3
"""TLS 1.3 の証明書の握手(src/tls13.c の段階 8 の分)を Python の ssl(OpenSSL)と確かめる。

Precision で動かす(ufs をビルドした後):
    cd ~/ufs && python3 tools/tls_check.py [--dir ~/ufs_tls] [--rounds 20]

  0. openssl で試験用の CA と サーバの証明書(P-256、SAN = IP:192.168.101.11 と DNS:ufs.test)を作り、
     ufs の設定(UFS_CONF_DIR の tls.chain / tls.key)へ置く(--dir に残す。客の tlshd の信頼する CA にも使う)。
  1. 陽性: Python の ssl をメモリの上の客にして ufs(`tlssrv`)と握手し、名前(IP)と鎖を確かめ、
     application_data を両向きに流す。Python が書いた鍵(keylog)と ufs の keylog が同じこと。
  2. 陰性: (a) ufs が CertificateVerify の署名を壊す(badsig)→ 客が断る、(b) 客が別の CA を信じる → 断る、
     (c) 客が別の名前(192.168.101.99)で繋ぐ → 断る。
"""
import argparse
import os
import re
import shutil
import ssl
import subprocess
import sys
import tempfile

SAN_IP = '192.168.101.11'


def sh(*args, cwd=None):
    r = subprocess.run(args, cwd=cwd, capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError('%s: %s' % (' '.join(args), r.stderr.strip()))
    return r.stdout


def make_certs(d):
    """CA と サーバの証明書を d に作る(あれば作り直さない)"""
    os.makedirs(d, exist_ok=True)
    if os.path.exists(os.path.join(d, 'srv.der')):
        return
    sh('openssl', 'ecparam', '-name', 'prime256v1', '-genkey', '-noout', '-out', 'ca.key', cwd=d)
    sh('openssl', 'req', '-x509', '-new', '-key', 'ca.key', '-sha256', '-days', '365', '-subj', '/CN=ufs test CA',
       '-out', 'ca.pem', cwd=d)
    sh('openssl', 'ecparam', '-name', 'prime256v1', '-genkey', '-noout', '-out', 'srv.key', cwd=d)
    sh('openssl', 'req', '-new', '-key', 'srv.key', '-subj', '/CN=ufs.test', '-out', 'srv.csr', cwd=d)
    with open(os.path.join(d, 'ext.cnf'), 'w') as f:
        f.write('subjectAltName=IP:%s,DNS:ufs.test\nbasicConstraints=CA:FALSE\nkeyUsage=digitalSignature\n'
                'extendedKeyUsage=serverAuth\n' % SAN_IP)
    sh('openssl', 'x509', '-req', '-in', 'srv.csr', '-CA', 'ca.pem', '-CAkey', 'ca.key', '-CAcreateserial',
       '-days', '365', '-sha256', '-extfile', 'ext.cnf', '-out', 'srv.pem', cwd=d)
    sh('openssl', 'x509', '-in', 'srv.pem', '-outform', 'DER', '-out', 'srv.der', cwd=d)
    sh('openssl', 'ec', '-in', 'srv.key', '-outform', 'DER', '-out', 'srv.key.der', cwd=d)
    # 陰性対照の「別の CA」
    sh('openssl', 'ecparam', '-name', 'prime256v1', '-genkey', '-noout', '-out', 'other.key', cwd=d)
    sh('openssl', 'req', '-x509', '-new', '-key', 'other.key', '-sha256', '-days', '365', '-subj', '/CN=other CA',
       '-out', 'other.pem', cwd=d)


def install_conf(d, conf):
    """ufs の設定へ: tls.chain = 葉の DER、tls.key = SEC1 の DER の中の d(7 バイト目から 32 バイト)"""
    os.makedirs(conf, exist_ok=True)
    key = open(os.path.join(d, 'srv.key.der'), 'rb').read()
    assert key[:7] == bytes.fromhex('30770201010420'), 'SEC1 の形が想定と違う'
    with open(os.path.join(conf, 'tls.key'), 'wb') as f:
        f.write(key[7:39])
    shutil.copy(os.path.join(d, 'srv.der'), os.path.join(conf, 'tls.chain'))


class Ufs:
    def __init__(self, conf):
        env = dict(os.environ, UFS_CONF_DIR=conf, UFS_SHM_DIR='/tmp/ufs_tls_shm')
        os.makedirs('/tmp/ufs_tls_shm', exist_ok=True)
        self.p = subprocess.Popen(['./build/ufs'], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, env=env)

    def cmd(self, line, wait=True):
        self.p.stdin.write(line + '\n')
        self.p.stdin.flush()
        if not wait:
            return []
        out = []
        while True:
            ln = self.p.stdout.readline()
            if ln == '':
                raise RuntimeError('ufs が終わった')
            ln = ln.rstrip('\r\n').lstrip('> ')
            if ln.startswith('tlssrv: '):
                if ln == 'tlssrv: end':
                    return out
                out.append(ln[len('tlssrv: '):])

    def feed(self, data):
        h = data.hex()
        for i in range(0, len(h), 400):
            self.cmd('tlssrv in ' + h[i:i + 400], wait=False)
        return self.cmd('tlssrv go')

    def close(self):
        try:
            self.p.stdin.write('quit\n')
            self.p.stdin.flush()
            self.p.wait(timeout=30)
        except Exception:
            self.p.kill()


def parse(lines):
    r = {'out': b'', 'app': b'', 'keylog': [], 'state': ''}
    for ln in lines:
        if ln.startswith('out '):
            r['out'] += bytes.fromhex(ln[4:])
        elif ln.startswith('app '):
            r['app'] += bytes.fromhex(ln[4:])
        elif ln.startswith('keylog '):
            r['keylog'].append(ln[7:])
        elif ln.startswith('state '):
            r['state'] = ln
    return r


def handshake(u, d, cafile, name, badsig=False, payload=b'hello ufs over TLS'):
    """1 回握手する。戻り値: (結果の文字列, 詳細)"""
    u.cmd('tlssrv new' + (' badsig' if badsig else ''))
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_verify_locations(cafile)
    klog = os.path.join(d, 'py_keylog.txt')
    if os.path.exists(klog):
        os.remove(klog)
    ctx.keylog_filename = klog
    inc, outg = ssl.MemoryBIO(), ssl.MemoryBIO()
    s = ctx.wrap_bio(inc, outg, server_hostname=name)
    ufs_keylog, states = [], []
    try:
        for _ in range(10):
            try:
                s.do_handshake()
                break
            except ssl.SSLWantReadError:
                pass
            data = outg.read()
            r = parse(u.feed(data))
            ufs_keylog += r['keylog']
            states.append(r['state'])
            if r['out']:
                inc.write(r['out'])
        else:
            return 'NG', '握手が終わらない %s' % states
    except ssl.SSLError as e:
        # 断った: 客の alert を ufs へ渡して、ufs の状態も見る
        data = outg.read()
        if data:
            states.append(parse(u.feed(data))['state'])
        return 'refused', '%s / ufs: %s' % (e.reason or e, states[-1] if states else '-')
    # 握手の後: 客の Finished を渡し、application_data を両向きに
    s.write(payload)
    r = parse(u.feed(outg.read()))
    states.append(r['state'])
    got_srv = r['app']
    back = b'reply from ufs'
    r2 = parse(u.cmd('tlssrv send ' + back.hex()))
    inc.write(r2['out'])
    got_cli = s.read(1024)
    # 鍵の書き出し: Python(OpenSSL)が書いたものと ufs が出したもの
    names = {'CLIENT_HANDSHAKE_TRAFFIC_SECRET', 'SERVER_HANDSHAKE_TRAFFIC_SECRET',
             'CLIENT_TRAFFIC_SECRET_0', 'SERVER_TRAFFIC_SECRET_0'}
    # OpenSSL は注釈の行と EXPORTER_SECRET も書く。比べるのは 4 つの秘密だけ
    py = {ln for ln in open(klog).read().split('\n') if ln.split(' ')[0] in names}
    uf = set(ufs_keylog)
    secret_names = {ln.split()[0] for ln in uf}
    ok = got_srv == payload and got_cli == back and uf == py and secret_names == names
    detail = '%s / %s / 平文 %s・%s / keylog %d 行 一致 %s / 証明書 %s / %s' % (
        s.version(), s.cipher()[0], got_srv == payload, got_cli == back, len(uf), uf == py,
        dict(x[0] for x in s.getpeercert()['subject'])['commonName'], [st for st in states if 'work' in st and 'work 0' not in st][:1])
    return ('ok' if ok else 'NG'), detail


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--dir', default=os.path.expanduser('~/ufs_tls'))
    ap.add_argument('--rounds', type=int, default=20)
    a = ap.parse_args()
    make_certs(a.dir)
    conf = tempfile.mkdtemp(prefix='ufs_tls_conf_')
    install_conf(a.dir, conf)
    ca = os.path.join(a.dir, 'ca.pem')
    other = os.path.join(a.dir, 'other.pem')
    u = Ufs(conf)
    bad = 0
    try:
        works = []
        for i in range(a.rounds):
            res, det = handshake(u, a.dir, ca, SAN_IP if i % 2 == 0 else 'ufs.test')
            m = re.search(r'work (\d+) 回 最大 (\d+) us', det)
            if m:
                works.append(int(m.group(2)))
            if res != 'ok':
                bad += 1
                print('  NG 陽性 %d: %s' % (i, det))
            elif i == 0:
                print('  陽性(例): ' + det)
        print('[tls] 陽性 %d 回: NG %d、tls13_work の 1 回の最長 %s us' % (a.rounds, bad, max(works) if works else '-'))
        negs = [('署名を壊す(badsig)', dict(cafile=ca, name=SAN_IP, badsig=True)),
                ('別の CA を信じる', dict(cafile=other, name=SAN_IP)),
                ('別の名前で繋ぐ', dict(cafile=ca, name='192.168.101.99'))]
        nbad = 0
        for label, kw in negs:
            res, det = handshake(u, a.dir, **kw)
            print('  陰性 %s: %s -- %s' % (label, res, det))
            if res != 'refused':
                nbad += 1
        print('[tls] 陰性 %d 個: 断られなかった %d' % (len(negs), nbad))
        print('[tls] %s' % ('合格' if bad == 0 and nbad == 0 else '不合格'))
        return 0 if bad == 0 and nbad == 0 else 1
    finally:
        u.close()
        shutil.rmtree(conf, ignore_errors=True)


if __name__ == '__main__':
    sys.exit(main())
