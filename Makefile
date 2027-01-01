# ufs -- ファイルストレージの試作(NFS / SMB -> 自製 FS -> ブロック側の模擬)。
#
# 層の決まり(PLAN.md 4 章):
#   src/fs/ src/vfs/ src/proto/ src/klib/  ファイル側。osal.h / blk_api.h / tcp.h / job.h だけを使う
#                                          (make check で tools/fs_freestanding_check.sh が機械的に検査する)
#   src/*.c                                vfio_nvme から写した部品(TCP/IP・mlx5・job・timer・crc・dif・crypto・TLS)
#   src/platform/x86-linux/                Linux に依存してよいのはここだけ(HAL・osal の実装・blk_emul・入口)
#
# hosted のビルド(libc / pthread にリンクする)。フラグは vfio_nvme と同じ:
#   -msse4.2 -mpclmul  crc32c.c / crc16t10.c の速い経路
#   --gc-sections       到達しない関数をリンクから落とす

CC      := gcc
CFLAGS  := -Wall -Wextra -O2 -mcx16 -ffunction-sections -fdata-sections -MMD -MP \
           -Iinclude -Isrc -Isrc/klib -Isrc/proto/rpc -Isrc/proto/nfs3 -Isrc/proto/nfs4 -Isrc/proto/smb -Isrc/proto/krb5 -Isrc/fs -Isrc/vfs -Isrc/platform/x86-linux -msse4.2 -mpclmul -pthread -D_GNU_SOURCE
HARDEN_CFLAGS  := -fstack-protector-strong -fstack-clash-protection -fcf-protection=full -fPIE \
                  -U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=3
HARDEN_LDFLAGS := -pie -Wl,-z,relro,-z,now -Wl,-z,noexecstack
CFLAGS  += $(HARDEN_CFLAGS)
# 試験用に定数を差し替える(例: make -B EXTRA_CFLAGS=-DOSAL_ARENA_MIB=1024)
CFLAGS  += $(EXTRA_CFLAGS)
LDFLAGS := -pthread -Wl,--gc-sections $(HARDEN_LDFLAGS)

BUILD_DIR := build
ifneq ($(SAN),)
BUILD_DIR := build-san
CFLAGS    := $(filter-out -D_FORTIFY_SOURCE=3,$(CFLAGS)) -fsanitize=$(SAN) -fno-omit-frame-pointer -g
LDFLAGS   += -fsanitize=$(SAN)
endif
TARGET := $(BUILD_DIR)/ufs

# x86-linux のプラットフォーム(HAL・osal・ブロック側の模擬・入口)
PLATFORM_OBJS := console hal_timer hal_smp hal_dma vfio osal_linux blk_emul dc_ntb klib_test rpc_test fs_test lock_test tls_test share_test part_test undo_test lk_test snd_test core0 main

# vfio_nvme から写した部品(NOTICE_vfio_nvme.md)
CORE_OBJS := crc32c crc16t10 dif crypto crypto_dh crypto_aes crypto_aes_x86 crypto_x25519 crypto_mlkem crypto_p256 crypto_smb tls13 \
             timer timestamp smplock job net_buf netif mlx5 mlx5_qp mlx5_net \
             tcp ip ipv6 ipfrag udp arp icmp pmtu tcpq

# ファイル側(freestanding)。段階が進むと src/fs / src/vfs / src/proto が増える
KLIB_OBJS := kmem kcmem kfmt kpi ksort kpar kbig ksip
PROTO_OBJS := xdr rpc_rm rpc rpc_gss rpcbind rpc_svc rpc_clnt nfs_export nfs3 mount3 nlm4 nfs4 nfs4_state nfs4_attr nfs4_cb \
              smb_svc smb_share smb2 smb2_ntlm smb2_file smb2_sec krb5_crypto krb5_asn1 krb5_ap krb5_gss
VFS_OBJS   := vfs_part vfs_undo vfs_lock vfs_stable vfs_acl vfs_fwd vfs_share
FS_OBJS    := fs_bc fs_bt fs_alloc fs_jnl fs_ops fs_file fs_mkfs fs_fsck fs_node fs_resize

OBJS := $(addprefix $(BUILD_DIR)/,$(addsuffix .o,$(PLATFORM_OBJS) $(CORE_OBJS) $(KLIB_OBJS) $(PROTO_OBJS) $(VFS_OBJS) $(FS_OBJS)))

.PHONY: all clean check freestanding

all: $(TARGET)

$(BUILD_DIR):
	mkdir -p $(BUILD_DIR)

$(BUILD_DIR)/%.o: src/platform/x86-linux/%.c | $(BUILD_DIR)
	$(CC) $(CFLAGS) -c $< -o $@

# 段階 12(コア 0 の停止): プロトコルの層(src/proto・src/vfs)の変数は専用の領域(ufs_pbss / ufs_pdata …)に置く。コア 0 が止まったとき、
# ほかのコアがこの領域を「設定を終えた時点の像」へ戻してプロトコルを立て直す(core0.c)。-fdata-sections を外して 1 つの .bss / .data に
# まとめ、objcopy で名前を付け替える(リンカが __start_ufs_pbss / __stop_ufs_pbss を作る)。
PROTO_CFLAGS := $(filter-out -fdata-sections,$(CFLAGS))
define proto_cc
	$(CC) $(PROTO_CFLAGS) -c $< -o $@
	objcopy --rename-section .bss=ufs_pbss --rename-section .data=ufs_pdata --rename-section .data.rel.local=ufs_pdrl \
	        --rename-section .data.rel=ufs_pdr $@
endef

# 共有とエクスポートの表は設定なので、巻き戻す領域に入れない(動いている間に足したものが、コア 0 の停止で消えないように。段階 17.2)
$(BUILD_DIR)/nfs_export.o: src/proto/nfs3/nfs_export.c | $(BUILD_DIR)
	$(CC) $(CFLAGS) -c $< -o $@
$(BUILD_DIR)/smb_share.o: src/proto/smb/smb_share.c | $(BUILD_DIR)
	$(CC) $(CFLAGS) -c $< -o $@

# 段階 29.6a(取り消しの記録、src/vfs/vfs_undo.h): 状態を書くファイルでは、コンパイラに書き込み 1 つずつの直前の関数の呼び出しを入れさせる
# (検査の道具の実行時の部品は使わない。関数は vfs_undo.c が用意する)。SAN=… のときは同じ名前を検査の道具が使うので入れない(記録なし)
UNDO_OBJS := $(addprefix $(BUILD_DIR)/,nfs4.o nfs4_state.o nfs4_cb.o nlm4.o rpc_clnt.o smb2.o smb2_file.o vfs_lock.o vfs_share.o vfs_fwd.o)
ifeq ($(SAN),)
$(UNDO_OBJS): PROTO_CFLAGS += -fsanitize=kernel-address --param asan-instrumentation-with-call-threshold=0 --param asan-stack=0 \
    --param asan-globals=0 --param asan-instrument-reads=0
UNDO_DEF := -DVUNDO_BUILD
endif
# 記録そのものは巻き戻す領域に置かない
$(BUILD_DIR)/vfs_undo.o: src/vfs/vfs_undo.c | $(BUILD_DIR)
	$(CC) $(CFLAGS) $(UNDO_DEF) -c $< -o $@

$(BUILD_DIR)/%.o: src/proto/rpc/%.c | $(BUILD_DIR)
	$(proto_cc)

$(BUILD_DIR)/%.o: src/proto/nfs3/%.c | $(BUILD_DIR)
	$(proto_cc)

$(BUILD_DIR)/%.o: src/proto/nfs4/%.c | $(BUILD_DIR)
	$(proto_cc)

$(BUILD_DIR)/%.o: src/proto/smb/%.c | $(BUILD_DIR)
	$(proto_cc)

$(BUILD_DIR)/%.o: src/proto/krb5/%.c | $(BUILD_DIR)
	$(proto_cc)

$(BUILD_DIR)/%.o: src/fs/%.c | $(BUILD_DIR)
	$(CC) $(CFLAGS) -c $< -o $@

$(BUILD_DIR)/%.o: src/vfs/%.c | $(BUILD_DIR)
	$(proto_cc)

$(BUILD_DIR)/%.o: src/klib/%.c | $(BUILD_DIR)
	$(CC) $(CFLAGS) -c $< -o $@

$(BUILD_DIR)/%.o: src/%.c | $(BUILD_DIR)
	$(CC) $(CFLAGS) -c $< -o $@

$(BUILD_DIR)/%.o: src/%.S | $(BUILD_DIR)
	$(CC) $(CFLAGS) -c $< -o $@

# mlx5.c は -O0 固定(vfio_nvme と同じ。-O2 だと ENABLE_HCA 直後の QUERY_ISSI が実機で毎回失敗する未解明の問題)。
$(BUILD_DIR)/mlx5.o: src/mlx5.c | $(BUILD_DIR)
	$(CC) $(filter-out -O2 -D_FORTIFY_SOURCE=3,$(CFLAGS)) -O0 -c $< -o $@

$(TARGET): $(OBJS)
	$(CC) $(LDFLAGS) $(OBJS) -o $@

# ファイル側が移植できるかの検査(PLAN.md 4.4)
freestanding:
	tools/fs_freestanding_check.sh

check: all freestanding

clean:
	rm -rf build build-san

-include $(OBJS:.o=.d)
