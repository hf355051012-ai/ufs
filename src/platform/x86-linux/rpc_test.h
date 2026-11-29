#ifndef RPC_TEST_H
#define RPC_TEST_H

/* ONC RPC の自己検査(rpc_process とレコードマークへ組み立てたバイト列を渡す)。0 = 合格。 */
int rpc_selftest(void);

#endif /* RPC_TEST_H */
