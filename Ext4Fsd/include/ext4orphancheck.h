/* SPDX-License-Identifier: GPL-2.0-only */
#pragma once

static __inline ULONG Ext4OrphanFileInode(const EXT2_SUPER_BLOCK *Sb)
{
    /* s_orphan_file_inum occupies the formerly reserved word at 0x280. */
    C_ASSERT(sizeof(*Sb) > 0x284);
    return *(UNALIGNED const ULONG *)((const UCHAR *)Sb + 0x280);
}

NTSTATUS Ext4CheckOrphanBlock(const EXT2_SUPER_BLOCK *Sb, ULONG Inode, ULONG Generation,
        ULONGLONG PhysicalBlock, const UCHAR *Image, ULONG Bytes);
NTSTATUS Ext4CheckEmptyOrphanFile(PEXT2_VCB Vcb, ULONG **Blocks, ULONG *Count);
VOID Ext4FreeOrphanCheckBlocks(ULONG *Blocks);
