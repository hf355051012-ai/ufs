/*=================================================================
 * ACL の共通の部品(段階 9、D7: mode + NFSv4 ACL。SMB の NT ACL もこれに写す)
 *
 * - vfs_acl_allowed:   ACL で、呼んだ人に need のどのビットを許すか(RFC 8881 6.2.1。FS の判定と同じ順で、全部のビットを見る)
 * - vfs_acl_inherit:   親の ACL から、作る子が受け継ぐ ACL を作る(RFC 8881 6.4.3 / NT の継承の規則)
 * ===============================================================*/
#ifndef VFS_ACL_H
#define VFS_ACL_H

#include "vfs.h"

uint32_t vfs_acl_allowed(const vfs_ace_t *a, uint32_t n, const vfs_cred_t *c, uint32_t uid, uint32_t gid, uint32_t need);
/* 受け継ぐ ACE を out へ(最大 cap 個)。返り値 = 数(0 = 受け継ぐものが無い: mode から決める)*/
uint32_t vfs_acl_inherit(const vfs_ace_t *parent, uint32_t n, int dir, vfs_ace_t *out, uint32_t cap);
int vfs_cred_in_group(const vfs_cred_t *c, uint32_t gid);

#endif
