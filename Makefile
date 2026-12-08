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
CFLAGS  := -Wall -Wextra -O2 -ffunction-sections -fdata-sections -MMD -MP \
           -Iinclude -Isrc -Isrc/klib -Isrc/proto/rpc -Isrc/proto/nfs3 -Isrc/proto/nfs4 -Isrc/proto/smb -Isrc/fs -Isrc/vfs -Isrc/platform/x86-linux -msse4.2 -mpclmul -pthread -D_GNU_SOURCE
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
PLATFORM_OBJS := console hal_timer hal_smp hal_dma vfio osal_linux blk_emul klib_test rpc_test fs_test lock_test tls_test main

# vfio_nvme から写した部品(NOTICE_vfio_nvme.md)
CORE_OBJS := crc32c crc16t10 dif crypto crypto_dh crypto_aes crypto_aes_x86 crypto_x25519 crypto_mlkem crypto_p256 crypto_smb tls13 \
             timer timestamp job net_buf netif mlx5 mlx5_qp mlx5_net \
             tcp ip ipv6 ipfrag udp arp icmp pmtu tcpq

# ファイル側(freestanding)。段階が進むと src/fs / src/vfs / src/proto が増える
KLIB_OBJS := kmem kfmt kpi ksort kpar
PROTO_OBJS := xdr rpc_rm rpc rpcbind rpc_svc rpc_clnt nfs_export nfs3 mount3 nlm4 nfs4 nfs4_state nfs4_attr nfs4_cb \
              smb_svc smb2 smb2_ntlm smb2_file smb2_sec
VFS_OBJS   := vfs_lock vfs_stable vfs_acl
FS_OBJS    := fs_bc fs_bt fs_alloc fs_jnl fs_ops fs_file fs_mkfs fs_fsck

OBJS := $(addprefix $(BUILD_DIR)/,$(addsuffix .o,$(PLATFORM_OBJS) $(CORE_OBJS) $(KLIB_OBJS) $(PROTO_OBJS) $(VFS_OBJS) $(FS_OBJS)))

.PHONY: all clean check freestanding

all: $(TARGET)

$(BUILD_DIR):
	mkdir -p $(BUILD_DIR)

$(BUILD_DIR)/%.o: src/platform/x86-linux/%.c | $(BUILD_DIR)
	$(CC) $(CFLAGS) -c $< -o $@

$(BUILD_DIR)/%.o: src/proto/rpc/%.c | $(BUILD_DIR)
	$(CC) $(CFLAGS) -c $< -o $@

$(BUILD_DIR)/%.o: src/proto/nfs3/%.c | $(BUILD_DIR)
	$(CC) $(CFLAGS) -c $< -o $@

$(BUILD_DIR)/%.o: src/proto/nfs4/%.c | $(BUILD_DIR)
	$(CC) $(CFLAGS) -c $< -o $@

$(BUILD_DIR)/%.o: src/proto/smb/%.c | $(BUILD_DIR)
	$(CC) $(CFLAGS) -c $< -o $@

$(BUILD_DIR)/%.o: src/fs/%.c | $(BUILD_DIR)
	$(CC) $(CFLAGS) -c $< -o $@

$(BUILD_DIR)/%.o: src/vfs/%.c | $(BUILD_DIR)
	$(CC) $(CFLAGS) -c $< -o $@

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
