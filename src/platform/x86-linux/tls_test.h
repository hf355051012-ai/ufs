#ifndef TLS_TEST_H
#define TLS_TEST_H
/* 段階 8(NFS の守り)の検査のコマンド(tls_test.c)*/
void p256_cmd(const char *arg);
void tlssrv_cmd(const char *arg);
void tls_nfs_cmd(const char *a2, const char *a3);   /* nfs tls on / off / keylog <file> */
void smbcrypto_cmd(const char *arg);                /* 段階 9: SMB の暗号部品の検算 */
#endif /* TLS_TEST_H */
