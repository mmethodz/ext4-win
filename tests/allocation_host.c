/* SPDX-License-Identifier: GPL-2.0-only */
#include "ext2fs.h"
#include "ext4allocation.h"

NTSTATUS TestRawAllocation(EXT2_SUPER_BLOCK *Disk, struct ext4_inode *Raw, PLARGE_INTEGER Size)
{
    struct super_block sb = {0};
    struct ext4_sb_info info = {0};
    struct inode node = {0};
    sb.s_fs_info = &info;
    sb.s_blocksize_bits = (UCHAR)(10 + Disk->s_log_block_size);
    info.s_es = Disk;
    info.s_inode_size = Disk->s_inode_size;
    node.i_sb = &sb;
    Ext2DecodeInode(&node, Raw);
    return Ext4InodeAccountedSize(&node, Size);
}

NTSTATUS TestStreamAllocation(ULONGLONG Blocks, LONGLONG Logical, BOOLEAN Reparse,
                             PLARGE_INTEGER Result, PLARGE_INTEGER Preserved)
{
    EXT2_FCB fcb = {0};
    EXT2_MCB mcb = {0};
    EXT2_CCB ccb = {0};
    NTSTATUS status;
    mcb.Inode.i_mode = S_IFREG | 0644;
    mcb.Inode.i_blocks = Blocks;
    fcb.Mcb = &mcb;
    fcb.Inode = &mcb.Inode;
    fcb.Header.AllocationSize.QuadPart = Logical;
    if (Reparse) ccb.SymLink = &mcb;
    status = Ext4FileReportedAllocation(&fcb, &ccb, Result);
    *Preserved = fcb.Header.AllocationSize;
    return status;
}
