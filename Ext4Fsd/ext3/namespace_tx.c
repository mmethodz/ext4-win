/* SPDX-License-Identifier: GPL-2.0-only */
#include "ext2fs.h"
#include "ext4volume_tx.h"
#include "ext4meta_tx.h"
#include "ext4namespace_tx.h"
#include "ext4growth_tx.h"
#include "ext4open.h"
#include "ext4write_cache.h"
#include "ext4indexed_dir.h"

static NTSTATUS GrowDirectory(PEXT2_VCB Vcb, EXT4_META_TX *Transaction,
    struct inode *Candidate, ULONGLONG *Home)
{
    ULONG count = 0, bytes = Vcb->BlockSize;
    ULONG tail = ext4_has_metadata_csum(&Vcb->sb) ? sizeof(struct ext4_dir_entry_tail) : 0;
    ULONG logical = (ULONG)(Candidate->i_size / bytes);
    PUCHAR image;
    struct ext4_dir_entry_2 *entry;
    NTSTATUS status;
    if (Candidate->i_size <= 0 || Candidate->i_size % bytes || logical >= 1024 ||
        Candidate->i_blocks > MAXULONGLONG - bytes / 512) return STATUS_NOT_SUPPORTED;
    status = Ext4AllocateRun(Vcb, Transaction, 1, Home, &count);
    if (!NT_SUCCESS(status)) return status;
    if (count != 1) return STATUS_DISK_CORRUPT_ERROR;
    status = Ext4InsertInitializedExtent(Candidate, logical, 1, *Home);
    if (!NT_SUCCESS(status)) return status;
    status = Ext4MetaTxBlock(Transaction, *Home, &image);
    if (!NT_SUCCESS(status)) return status;
    RtlZeroMemory(image, bytes);
    entry = (struct ext4_dir_entry_2 *)image;
    entry->rec_len = (USHORT)(bytes - tail);
    if (tail) initialize_dirent_tail((struct ext4_dir_entry_tail *)(image + bytes - tail), bytes);
    Candidate->i_size += bytes;
    Candidate->i_blocks += bytes / 512;
    ext4_dirent_csum_set(Candidate, (struct ext4_dir_entry *)image);
    return Ext4ValidateDirectoryBlock(Candidate, image);
}

NTSTATUS Ext4DirectoryBlockHome(struct inode *dir, ULONG logical, ULONGLONG *home)
{
    EXT4_EXTENT_HEADER *header = get_ext4_header(dir);
    EXT4_EXTENT *entry = (EXT4_EXTENT *)(header + 1);
    ULONG i;
    ULONGLONG previous = 0;
    if (header->eh_magic != EXT4_EXT_MAGIC || header->eh_depth ||
        header->eh_max != 4 || !header->eh_entries || header->eh_entries > 4)
        return STATUS_NOT_SUPPORTED;
    *home = 0;
    for (i = 0; i < header->eh_entries; ++i) {
        ULONGLONG end = (ULONGLONG)entry[i].ee_block + entry[i].ee_len;
        if (!entry[i].ee_len || entry[i].ee_len > 32768 || entry[i].ee_block < previous)
            return STATUS_DISK_CORRUPT_ERROR;
        if (logical >= entry[i].ee_block && logical < end)
            *home = (((ULONGLONG)entry[i].ee_start_hi << 32) | entry[i].ee_start_lo) + logical - entry[i].ee_block;
        previous = end;
    }
    return *home ? STATUS_SUCCESS : STATUS_NOT_SUPPORTED;
}

/* Validate the entire block before selecting free space. ext4 stores the
 * checksum tail outside ordinary directory records. */
static NTSTATUS DirectorySlot(struct inode *dir, PUCHAR image, const UCHAR *name,
    ULONG bytes, ULONG *position, BOOLEAN *split)
{
    ULONG offset = 0, limit = dir->i_sb->s_blocksize;
    ULONG required = (8 + bytes + 3) & ~3u;
    NTSTATUS status = Ext4ValidateDirectoryBlock(dir, image);
    if (!NT_SUCCESS(status)) return status;
    *position = MAXULONG;
    if (ext4_has_metadata_csum(dir->i_sb)) {
        limit -= sizeof(struct ext4_dir_entry_tail);
    }
    while (offset < limit) {
        struct ext4_dir_entry_2 *entry = (struct ext4_dir_entry_2 *)(image + offset);
        ULONG record, used;
        if (limit - offset < 8) return STATUS_DISK_CORRUPT_ERROR;
        record = entry->rec_len;
        used = (8 + entry->name_len + 3) & ~3u;
        if (record < 8 || (record & 3) || record > limit - offset || used > record)
            return STATUS_DISK_CORRUPT_ERROR;
        if (entry->inode && Ext4Utf8NamesEqual((UCHAR *)entry->name, entry->name_len, name, bytes))
            return STATUS_OBJECT_NAME_COLLISION;
        if (*position == MAXULONG && ((!entry->inode && record >= required) ||
            (entry->inode && record - used >= required))) {
            *position = offset;
            *split = !!entry->inode;
        }
        offset += record;
    }
    return offset == limit ? STATUS_SUCCESS : STATUS_DISK_CORRUPT_ERROR;
}

NTSTATUS Ext4ValidateDirectoryBlock(struct inode *dir, const UCHAR *image)
{
    ULONG offset = 0, limit = dir->i_sb->s_blocksize;
    if (ext4_has_metadata_csum(dir->i_sb)) {
        if (!ext4_dirent_csum_verify(dir, (struct ext4_dir_entry *)image))
            return STATUS_DISK_CORRUPT_ERROR;
        limit -= sizeof(struct ext4_dir_entry_tail);
    }
    while (offset < limit) {
        const struct ext4_dir_entry_2 *entry = (const struct ext4_dir_entry_2 *)(image + offset);
        ULONG record, used;
        if (limit - offset < 8) return STATUS_DISK_CORRUPT_ERROR;
        record = entry->rec_len;
        used = (8 + entry->name_len + 3) & ~3u;
        if (record < 8 || (record & 3) || record > limit - offset || used > record ||
            (entry->inode && (!entry->name_len || entry->inode > EXT4_SB(dir->i_sb)->s_es->s_inodes_count)))
            return STATUS_DISK_CORRUPT_ERROR;
        if (entry->inode) {
            WCHAR decoded[255];
            ULONG decodedBytes = 0, i;
            if (Ext4DecodeUtf8((const UCHAR *)entry->name, entry->name_len,
                    decoded, sizeof(decoded), &decodedBytes) != STATUS_SUCCESS)
                return STATUS_NOT_SUPPORTED;
            for (i = 0; i < entry->name_len; ++i)
                if (!entry->name[i] || entry->name[i] == '/') return STATUS_DISK_CORRUPT_ERROR;
        }
        offset += record;
    }
    return offset == limit ? STATUS_SUCCESS : STATUS_DISK_CORRUPT_ERROR;
}

static NTSTATUS AllocateInode(PEXT2_VCB Vcb, EXT4_META_TX *tx, ULONG hint, BOOLEAN directory, PULONG number)
{
    ULONG group, scan, bit, perGroup = Vcb->SuperBlock->s_inodes_per_group;
    NTSTATUS status;
    for (scan = 0; scan < Vcb->sbi.s_groups_count; ++scan) {
        struct ext4_group_desc *originalDesc, *gd;
        struct buffer_head *reference = NULL, bitmap = {0};
        PUCHAR descriptor, bits, superImage;
        PEXT2_SUPER_BLOCK super;
        ULONG slot, initialized, actualFree = 0;
        ULONGLONG home;
        group = (hint + scan) % Vcb->sbi.s_groups_count;
        originalDesc = ext4_get_group_desc(&Vcb->sb, group, &reference);
        if (!originalDesc || !reference) return STATUS_DISK_CORRUPT_ERROR;
        if (!ext4_group_desc_csum_verify(&Vcb->sb, group, originalDesc) ||
            ext4_free_inodes_count(&Vcb->sb, originalDesc) > perGroup ||
            (ext4_has_group_desc_csum(&Vcb->sb) &&
             ext4_itable_unused_count(&Vcb->sb, originalDesc) > ext4_free_inodes_count(&Vcb->sb, originalDesc))) {
            brelse(reference);
            return STATUS_DISK_CORRUPT_ERROR;
        }
        if (!ext4_free_inodes_count(&Vcb->sb, originalDesc) ||
            (originalDesc->bg_flags & (EXT4_BG_INODE_UNINIT | EXT4_BG_BLOCK_UNINIT))) {
            brelse(reference);
            continue;
        }
        home = reference->b_blocknr;
        slot = (ULONG)((PUCHAR)originalDesc - (PUCHAR)reference->b_data);
        brelse(reference);
        if (slot > Vcb->BlockSize - Vcb->sbi.s_desc_size) return STATUS_DISK_CORRUPT_ERROR;
        status = Ext4MetaTxBlock(tx, home, &descriptor);
        if (!NT_SUCCESS(status)) return status;
        gd = (struct ext4_group_desc *)(descriptor + slot);
        if (!ext4_group_desc_csum_verify(&Vcb->sb, group, gd)) return STATUS_DISK_CORRUPT_ERROR;
        status = Ext4MetaTxBlock(tx, ext4_inode_bitmap(&Vcb->sb, gd), &bits);
        if (!NT_SUCCESS(status)) return status;
        bitmap.b_data = (PCHAR)bits;
        if (!ext4_inode_bitmap_csum_verify(&Vcb->sb, group, gd, &bitmap, perGroup / 8))
            return STATUS_DISK_CORRUPT_ERROR;
        /* GDT_CSUM authenticates the descriptor, not the bitmap. Check its
         * population against the protected counter before changing either. */
        if (ext4_has_feature_gdt_csum(&Vcb->sb) && !ext4_has_metadata_csum(&Vcb->sb)) {
            for (bit = 0; bit < perGroup / 8; ++bit) {
                UCHAR used = bits[bit];
                used = (UCHAR)(used - ((used >> 1) & 0x55));
                used = (UCHAR)((used & 0x33) + ((used >> 2) & 0x33));
                actualFree += 8 - ((used + (used >> 4)) & 0x0f);
            }
            if (actualFree != ext4_free_inodes_count(&Vcb->sb, gd))
                return STATUS_DISK_CORRUPT_ERROR;
        }
        for (bit = 0; bit < perGroup; ++bit) {
            ULONG candidate = group * perGroup + bit + 1;
            if (!Ext4UserInodeNumber(Vcb->SuperBlock, candidate))
                continue;
            if (!(bits[bit / 8] & (1u << (bit % 8)))) break;
        }
        if (bit == perGroup) return STATUS_DISK_CORRUPT_ERROR;
        status = Ext4MetaTxBlock(tx, SUPER_BLOCK_OFFSET / Vcb->BlockSize, &superImage);
        if (!NT_SUCCESS(status)) return status;
        super = (PEXT2_SUPER_BLOCK)(superImage + SUPER_BLOCK_OFFSET % Vcb->BlockSize);
        if (!super->s_free_inodes_count || !ext4_superblock_csum_verify(super))
            return STATUS_DISK_CORRUPT_ERROR;
        bits[bit / 8] |= (UCHAR)(1u << (bit % 8));
        ext4_free_inodes_set(&Vcb->sb, gd, ext4_free_inodes_count(&Vcb->sb, gd) - 1);
        if (directory) {
            ULONG used = ext4_used_dirs_count(&Vcb->sb, gd);
            if (used >= perGroup) return STATUS_DISK_CORRUPT_ERROR;
            ext4_used_dirs_set(&Vcb->sb, gd, used + 1);
        }
        initialized = perGroup - ext4_itable_unused_count(&Vcb->sb, gd);
        if (bit >= initialized) ext4_itable_unused_set(&Vcb->sb, gd, perGroup - bit - 1);
        ext4_inode_bitmap_csum_set(&Vcb->sb, group, gd, &bitmap, perGroup / 8);
        ext4_group_desc_csum_set(&Vcb->sb, group, gd);
        --super->s_free_inodes_count;
        if (super->s_feature_ro_compat & EXT4_FEATURE_RO_COMPAT_METADATA_CSUM)
            super->s_checksum = ext4_superblock_csum(super);
        *number = group * perGroup + bit + 1;
        return STATUS_SUCCESS;
    }
    return STATUS_DISK_FULL;
}

static NTSTATUS CreateNode(PEXT2_VCB Vcb, PEXT2_FCB Parent,
    const UNICODE_STRING *Name, ULONG Uid, ULONG Gid, BOOLEAN directory)
{
    EXT4_META_TX tx = {0};
    struct inode candidate, inode = {0};
    LARGE_INTEGER now;
    PUCHAR scratch = NULL, image, table;
    UCHAR name[255];
    ULONG bytes, i, blocks, position = MAXULONG, number, slot, seconds, extra;
    BOOLEAN split = FALSE, indexed;
    ULONGLONG selected = 0, home;
    LONGLONG inodeOffset;
    NTSTATUS status = STATUS_NOT_SUPPORTED;
    struct ext4_inode *raw;
    EXT4_EXTENT_HEADER *extent;
    if (!Vcb || !Parent || !Name || !Name->Buffer || !Vcb->VolumeTx ||
        !IsDirectory(Parent) || (Parent->Inode->i_flags != EXT4_EXTENTS_FL &&
         (directory || Parent->Inode->i_flags != (EXT4_EXTENTS_FL | EXT4_INDEX_FL))) ||
        Parent->Inode->i_needs_acl || Parent->Inode->i_has_default_acl ||
        Parent->Inode->i_file_acl || Parent->Inode->i_size <= 0 ||
        Parent->Inode->i_size % Vcb->BlockSize)
        return STATUS_NOT_SUPPORTED;
    if (Parent->Inode->i_ino != EXT2_ROOT_INO &&
        !Ext4UserInodeNumber(Vcb->SuperBlock, (ULONG)Parent->Inode->i_ino))
        return STATUS_ACCESS_DENIED;
    if (IsFileDeleted(Parent->Mcb) || FlagOn(Parent->Flags, FCB_DELETE_PENDING))
        return STATUS_DELETE_PENDING;
    if (directory && (Parent->Inode->i_nlink < 2 || Parent->Inode->i_nlink >= 65000))
        return STATUS_TOO_MANY_LINKS;
    status = Ext4NamespaceName(Name, name, &bytes);
    if (!NT_SUCCESS(status)) return status;
    blocks = (ULONG)(Parent->Inode->i_size / Vcb->BlockSize);
    if (!blocks || blocks > 1024) return STATUS_NOT_SUPPORTED;
    indexed = !!(Parent->Inode->i_flags & EXT4_INDEX_FL);
    __try {
        scratch = Ext2AllocatePool(NonPagedPool, Vcb->BlockSize, 'nT4E');
        if (!scratch) { status = STATUS_INSUFFICIENT_RESOURCES; __leave; }
        if (indexed) {
            status = Ext4FindIndexedSlot(Vcb, Parent->Inode, name, bytes, &selected, &position, &split);
            if (!NT_SUCCESS(status)) __leave;
        } else for (i = 0; i < blocks; ++i) {
            ULONG found;
            BOOLEAN isSplit;
            status = Ext4DirectoryBlockHome(Parent->Inode, i, &home);
            if (!NT_SUCCESS(status)) __leave;
            if (!Ext4VolumeDataBlock(Vcb->VolumeTx, home)) { status = STATUS_DISK_CORRUPT_ERROR; __leave; }
            status = Ext4RawVolumeRead(Vcb, home, scratch);
            if (!NT_SUCCESS(status)) __leave;
            status = DirectorySlot(Parent->Inode, scratch, name, bytes, &found, &isSplit);
            if (!NT_SUCCESS(status)) __leave;
            if (!selected && found != MAXULONG) { selected = home; position = found; split = isSplit; }
        }
        if (Parent->SectionObject.DataSectionObject &&
            !CcPurgeCacheSection(&Parent->SectionObject, NULL, 0, FALSE)) {
            status = STATUS_USER_MAPPED_FILE; __leave;
        }
        status = Ext4MetaTxInit(&tx, Vcb, 12);
        if (!NT_SUCCESS(status)) __leave;
        candidate = *Parent->Inode;
        if (!selected) {
            if (indexed) { status = STATUS_NOT_SUPPORTED; __leave; }
            status = GrowDirectory(Vcb, &tx, &candidate, &selected);
            if (!NT_SUCCESS(status)) __leave;
            position = 0;
            split = FALSE;
        }
        status = AllocateInode(Vcb, &tx, (ULONG)(Parent->Inode->i_ino - 1) / Vcb->SuperBlock->s_inodes_per_group, directory, &number);
        if (!NT_SUCCESS(status)) __leave;
        if (!Ext2GetInodeLba(Vcb, number, &inodeOffset) || inodeOffset < 0) {
            status = STATUS_DISK_CORRUPT_ERROR; __leave;
        }
        slot = (ULONG)((ULONGLONG)inodeOffset % Vcb->BlockSize);
        if (slot > Vcb->BlockSize - Vcb->InodeSize) { status = STATUS_DISK_CORRUPT_ERROR; __leave; }
        status = Ext4MetaTxBlock(&tx, inodeOffset / Vcb->BlockSize, &table);
        if (!NT_SUCCESS(status)) __leave;
        raw = (struct ext4_inode *)(table + slot);
        if (raw->i_links_count) { status = STATUS_DISK_CORRUPT_ERROR; __leave; }
        inode.i_generation = raw->i_generation + 1;
        if (!inode.i_generation) inode.i_generation = 1;
        RtlZeroMemory(raw, Vcb->InodeSize);
        inode.i_sb = &Vcb->sb;
        inode.i_ino = number;
        inode.i_mode = directory ? S_IFDIR | 0755 | (Parent->Inode->i_mode & S_ISGID) : S_IFREG | 0644;
        inode.i_uid = Uid;
        inode.i_gid = (Parent->Inode->i_mode & S_ISGID) ? Parent->Inode->i_gid : Gid;
        inode.i_nlink = directory ? 2 : 1;
        inode.i_flags = EXT4_EXTENTS_FL;
        inode.i_extra_isize = Vcb->SuperBlock->s_want_extra_isize;
        extent = get_ext4_header(&inode);
        extent->eh_magic = EXT4_EXT_MAGIC;
        extent->eh_max = 4;
        KeQuerySystemTime(&now);
        Ext2SetInodeTime(&now, &seconds, &extra);
        inode.i_atime = seconds;
        inode.i_atime_extra = extra;
        inode.i_ctime = inode.i_mtime = inode.i_crtime = inode.i_atime;
        inode.i_ctime_extra = inode.i_mtime_extra = inode.i_crtime_extra = inode.i_atime_extra;
        if (directory) {
            ULONG allocated = 0, tail = ext4_has_metadata_csum(&Vcb->sb) ? sizeof(struct ext4_dir_entry_tail) : 0;
            ULONGLONG newHome = 0;
            PUCHAR block;
            EXT4_EXTENT *mapping = (EXT4_EXTENT *)(extent + 1);
            struct ext4_dir_entry_2 *dot, *dotdot;
            status = Ext4AllocateRun(Vcb, &tx, 1, &newHome, &allocated);
            if (!NT_SUCCESS(status)) __leave;
            if (allocated != 1) { status = STATUS_DISK_CORRUPT_ERROR; __leave; }
            status = Ext4MetaTxBlock(&tx, newHome, &block);
            if (!NT_SUCCESS(status)) __leave;
            inode.i_size = Vcb->BlockSize;
            inode.i_blocks = Vcb->BlockSize / 512;
            extent->eh_entries = 1;
            mapping->ee_len = 1;
            mapping->ee_start_lo = (ULONG)newHome;
            mapping->ee_start_hi = (USHORT)(newHome >> 32);
            RtlZeroMemory(block, Vcb->BlockSize);
            dot = (struct ext4_dir_entry_2 *)block;
            dot->inode = number;
            dot->rec_len = 12;
            dot->name_len = 1;
            dot->file_type = EXT4_FT_DIR;
            dot->name[0] = '.';
            dotdot = (struct ext4_dir_entry_2 *)(block + 12);
            dotdot->inode = (ULONG)Parent->Inode->i_ino;
            dotdot->rec_len = (USHORT)(Vcb->BlockSize - 12 - tail);
            dotdot->name_len = 2;
            dotdot->file_type = EXT4_FT_DIR;
            dotdot->name[0] = dotdot->name[1] = '.';
            if (tail) initialize_dirent_tail((struct ext4_dir_entry_tail *)(block + Vcb->BlockSize - tail), Vcb->BlockSize);
            ext4_dirent_csum_set(&inode, (struct ext4_dir_entry *)block);
            status = Ext4ValidateDirectoryBlock(&inode, block);
            if (!NT_SUCCESS(status)) __leave;
        }
        if (!Ext2EncodeInode(raw, &inode)) { status = STATUS_DISK_CORRUPT_ERROR; __leave; }
        candidate.i_mtime = candidate.i_ctime = inode.i_atime;
        candidate.i_mtime_extra = candidate.i_ctime_extra = inode.i_atime_extra;
        if (directory) ++candidate.i_nlink;
        status = Ext4MetaTxInode(&tx, &candidate);
        if (!NT_SUCCESS(status)) __leave;
        status = Ext4MetaTxBlock(&tx, selected, &image);
        if (!NT_SUCCESS(status)) __leave;
        {
            struct ext4_dir_entry_2 *entry = (struct ext4_dir_entry_2 *)(image + position);
            ULONG record = entry->rec_len;
            if (split) {
                ULONG used = (8 + entry->name_len + 3) & ~3u;
                entry->rec_len = (USHORT)used;
                entry = (struct ext4_dir_entry_2 *)((PUCHAR)entry + used);
                record -= used;
            }
            RtlZeroMemory(entry, record);
            entry->inode = number;
            entry->rec_len = (USHORT)record;
            entry->name_len = (UCHAR)bytes;
            entry->file_type = directory ? EXT4_FT_DIR : EXT4_FT_REG_FILE;
            RtlCopyMemory(entry->name, name, bytes);
            ext4_dirent_csum_set(&candidate, (struct ext4_dir_entry *)image);
        }
        status = Ext4ValidateDirectoryBlock(&candidate, image);
        if (!NT_SUCCESS(status)) __leave;
        status = Ext4MetaTxCommit(&tx, NULL, 0);
        if (!NT_SUCCESS(status)) __leave;
        /* Per-handle htree enumeration caches compare this volatile version.
         * Publish it only after the namespace transaction is durable. */
        ++candidate.i_version;
        *Parent->Inode = candidate;
        Parent->Mcb->LastWriteTime = Parent->Mcb->ChangeTime = now;
        Parent->Header.FileSize.QuadPart = candidate.i_size;
        Parent->Header.AllocationSize.QuadPart = candidate.i_size;
        Parent->Header.ValidDataLength.QuadPart = candidate.i_size;
        ClearFlag(Parent->Mcb->Flags, MCB_ZONE_INITED);
        Ext2ClearAllExtents(&Parent->Mcb->Extents);
        status = Ext4PublishWriteCaches(Parent, NULL);
        if (!NT_SUCCESS(status)) SetLongFlag(Vcb->Flags, VCB_DISMOUNT_PENDING);
    } __finally {
        Ext4MetaTxDestroy(&tx);
        if (scratch) Ext2FreePool(scratch, 'nT4E');
    }
    return status;
}

NTSTATUS Ext4CreateRegularTx(PEXT2_VCB Vcb, PEXT2_FCB Parent,
    const UNICODE_STRING *Name, ULONG Uid, ULONG Gid)
{
    return CreateNode(Vcb, Parent, Name, Uid, Gid, FALSE);
}

NTSTATUS Ext4CreateDirectoryTx(PEXT2_VCB Vcb, PEXT2_FCB Parent,
    const UNICODE_STRING *Name, ULONG Uid, ULONG Gid)
{
    return CreateNode(Vcb, Parent, Name, Uid, Gid, TRUE);
}
