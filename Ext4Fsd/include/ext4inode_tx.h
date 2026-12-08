/* SPDX-License-Identifier: GPL-2.0-only */
#pragma once

typedef struct _EXT4_INODE_UPDATE {
    ULONGLONG Home;
    PVOID Bcb;
    PVOID CachedBlock;
    ULONG Bytes;
    PEXT2_VCB CacheWriteVcb;
} EXT4_INODE_UPDATE;

/* Hold the volume transaction lock from preparation through release. All
 * inode-table mutations on the volume use that same lock, including changes
 * to different inode slots in one filesystem block. The caller supplies one
 * filesystem block of nonpaged storage for the immutable metadata image. */
NTSTATUS Ext4PrepareInodeBlock(PEXT2_VCB Vcb, struct inode *candidate,
        PUCHAR image, EXT4_INODE_UPDATE *update);

/* A successful durable commit supplies its after-image. An aborted operation
 * supplies NULL. The held cache page stays clean, so the lazy writer cannot
 * later overwrite a newer raw transaction with an old inode-table image. */
VOID Ext4ReleaseInodeBlock(EXT4_INODE_UPDATE *update, const UCHAR *committedImage);
