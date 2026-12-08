/* SPDX-License-Identifier: GPL-2.0-only */
#include "ext2fs.h"
#include "ext4open.h"
#include "ext4unlink_tx.h"
#include "ext4namespace_tx.h"
#include "ext4meta_tx.h"
#include "ext4volume_tx.h"
#include "ext4truncate_tx.h"
#include "ext4write_cache.h"
#include "ext4indexed_dir.h"

static NTSTATUS ValidateParent(PEXT2_FCB Fcb)
{
    PEXT2_MCB parent = Fcb->Mcb->Parent;
    EXT2_IRP_CONTEXT subject = {0};
    ULONG role;
    if (!parent || !S_ISDIR(parent->Inode.i_mode) ||
        (parent->Inode.i_flags != EXT4_EXTENTS_FL &&
         (parent->Inode.i_flags != (EXT4_EXTENTS_FL | EXT4_INDEX_FL) || !S_ISREG(Fcb->Inode->i_mode))) ||
        parent->Inode.i_file_acl || parent->Inode.i_needs_acl || (parent->Inode.i_mode & 01000) ||
        (parent->Inode.i_ino != EXT2_ROOT_INO &&
         !Ext4UserInodeNumber(Fcb->Vcb->SuperBlock, parent->Inode.i_ino)))
        return STATUS_NOT_SUPPORTED;
    role = Ext4CaptureCurrentRole(&subject.ReaderIds);
    if (!role || (role != EXT2_ROLE_ROOT && !Ext2ReaderAllowed(&subject, &parent->Inode, 3)))
        return STATUS_ACCESS_DENIED;
    return STATUS_SUCCESS;
}

static NTSTATUS EmptyDirectory(PEXT2_FCB Fcb, UCHAR *Scratch)
{
    PEXT2_VCB vcb = Fcb->Vcb;
    struct inode *dir = Fcb->Inode;
    ULONG i, offset, blocks, dots = 0;
    ULONGLONG home;
    NTSTATUS status;
    if (!S_ISDIR(dir->i_mode)) return STATUS_SUCCESS;
    if (dir->i_size <= 0 || dir->i_size % vcb->BlockSize || dir->i_size / vcb->BlockSize > 1024)
        return STATUS_NOT_SUPPORTED;
    blocks = (ULONG)(dir->i_size / vcb->BlockSize);
    for (i = 0; i < blocks; ++i) {
        ULONG limit = vcb->BlockSize;
        status = Ext4DirectoryBlockHome(dir, i, &home);
        if (!NT_SUCCESS(status)) return status;
        if (!Ext4VolumeDataBlock(vcb->VolumeTx, home)) return STATUS_DISK_CORRUPT_ERROR;
        status = Ext4RawVolumeRead(vcb, home, Scratch);
        if (NT_SUCCESS(status)) status = Ext4ValidateDirectoryBlock(dir, Scratch);
        if (!NT_SUCCESS(status)) return status;
        if (ext4_has_metadata_csum(&vcb->sb)) limit -= sizeof(struct ext4_dir_entry_tail);
        for (offset = 0; offset < limit;) {
            struct ext4_dir_entry_2 *de = (struct ext4_dir_entry_2 *)(Scratch + offset);
            if (de->inode) {
                if (de->name_len == 1 && de->name[0] == '.' && de->inode == dir->i_ino && !(dots & 1)) dots |= 1;
                else if (de->name_len == 2 && de->name[0] == '.' && de->name[1] == '.' &&
                    de->inode == Fcb->Mcb->Parent->Inode.i_ino && !(dots & 2)) dots |= 2;
                else return STATUS_DIRECTORY_NOT_EMPTY;
            }
            offset += de->rec_len;
        }
    }
    return dots == 3 ? STATUS_SUCCESS : STATUS_DISK_CORRUPT_ERROR;
}

static NTSTATUS FreeInode(EXT4_META_TX *Tx, struct inode *Node)
{
    PEXT2_VCB vcb = Tx->Vcb;
    ULONG per = vcb->SuperBlock->s_inodes_per_group;
    ULONG group = (Node->i_ino - 1) / per, bit = (Node->i_ino - 1) % per, slot;
    struct ext4_group_desc *original, *gd;
    struct buffer_head *reference = NULL, bitmap = {0};
    PUCHAR image, bits, superImage;
    PEXT2_SUPER_BLOCK super;
    ULONGLONG home;
    NTSTATUS status;
    original = ext4_get_group_desc(&vcb->sb, group, &reference);
    if (!original || !reference) return STATUS_DISK_CORRUPT_ERROR;
    home = reference->b_blocknr;
    slot = (ULONG)((PUCHAR)original - (PUCHAR)reference->b_data);
    brelse(reference);
    if (slot > vcb->BlockSize - vcb->sbi.s_desc_size) return STATUS_DISK_CORRUPT_ERROR;
    status = Ext4MetaTxBlock(Tx, home, &image);
    if (!NT_SUCCESS(status)) return status;
    gd = (struct ext4_group_desc *)(image + slot);
    if (!ext4_group_desc_csum_verify(&vcb->sb, group, gd) || (gd->bg_flags & EXT4_BG_INODE_UNINIT) ||
        ext4_free_inodes_count(&vcb->sb, gd) >= per) return STATUS_DISK_CORRUPT_ERROR;
    status = Ext4MetaTxBlock(Tx, ext4_inode_bitmap(&vcb->sb, gd), &bits);
    if (!NT_SUCCESS(status)) return status;
    bitmap.b_data = (PCHAR)bits;
    if (!ext4_inode_bitmap_csum_verify(&vcb->sb, group, gd, &bitmap, per / 8) ||
        !(bits[bit / 8] & (1u << (bit % 8)))) return STATUS_DISK_CORRUPT_ERROR;
    status = Ext4MetaTxBlock(Tx, SUPER_BLOCK_OFFSET / vcb->BlockSize, &superImage);
    if (!NT_SUCCESS(status)) return status;
    super = (PEXT2_SUPER_BLOCK)(superImage + SUPER_BLOCK_OFFSET % vcb->BlockSize);
    if (super->s_free_inodes_count >= super->s_inodes_count) return STATUS_DISK_CORRUPT_ERROR;
    bits[bit / 8] &= ~(1u << (bit % 8));
    ext4_free_inodes_set(&vcb->sb, gd, ext4_free_inodes_count(&vcb->sb, gd) + 1);
    if (S_ISDIR(Node->i_mode)) {
        ULONG used = ext4_used_dirs_count(&vcb->sb, gd);
        if (!used) return STATUS_DISK_CORRUPT_ERROR;
        ext4_used_dirs_set(&vcb->sb, gd, used - 1);
    }
    ext4_inode_bitmap_csum_set(&vcb->sb, group, gd, &bitmap, per / 8);
    ext4_group_desc_csum_set(&vcb->sb, group, gd);
    ++super->s_free_inodes_count;
    if (super->s_feature_ro_compat & EXT4_FEATURE_RO_COMPAT_METADATA_CSUM)
        super->s_checksum = ext4_superblock_csum(super);
    return STATUS_SUCCESS;
}

NTSTATUS Ext4SetDispositionTx(PEXT2_IRP_CONTEXT Context, PEXT2_FCB Fcb, BOOLEAN Delete)
{
    PEXT2_VCB vcb = Fcb->Vcb;
    UCHAR *scratch = NULL;
    EXT4_META_TX preflight = {0};
    struct inode candidate;
    LARGE_INTEGER zero = {0};
    NTSTATUS status = STATUS_NOT_SUPPORTED;
    if (!Context->FileObject->DeleteAccess || !Context->Ccb || Context->Ccb->SymLink)
        return STATUS_ACCESS_DENIED;
    ExAcquireResourceExclusiveLite(&vcb->MainResource, TRUE);
    ExAcquireResourceExclusiveLite(&Fcb->MainResource, TRUE);
    __try {
        if (!vcb->VolumeTx || !Ext4DeletableInodeAllowed(Fcb->Inode) || Fcb->OpenHandleCount != 1 ||
            IsFileDeleted(Fcb->Mcb)) __leave;
        status = ValidateParent(Fcb);
        if (!NT_SUCCESS(status)) __leave;
        if (Delete) {
            if (FlagOn(Fcb->Mcb->Parent->Inode.i_flags, EXT4_INDEX_FL)) {
                UCHAR name[255];
                ULONG bytes, position;
                ULONGLONG home;
                status = Ext4NamespaceName(&Fcb->Mcb->ShortName, name, &bytes);
                if (NT_SUCCESS(status)) status = Ext4FindIndexedEntry(vcb, &Fcb->Mcb->Parent->Inode,
                    name, bytes, Fcb->Inode->i_ino, &home, &position);
                if (!NT_SUCCESS(status)) __leave;
            }
            if (IsDirectory(Fcb)) {
                scratch = Ext2AllocatePool(NonPagedPool, vcb->BlockSize, 'uT4E');
                if (!scratch) { status = STATUS_INSUFFICIENT_RESOURCES; __leave; }
                status = EmptyDirectory(Fcb, scratch);
            } else status = Ext4PrepareWriteCaches(Fcb, &zero, 1);
            if (!NT_SUCCESS(status)) __leave;
            status = Ext4MetaTxInit(&preflight, vcb, 128);
            candidate = *Fcb->Inode;
            if (NT_SUCCESS(status)) status = Ext4StageTruncateTx(&preflight, &candidate, 0);
            if (NT_SUCCESS(status)) status = FreeInode(&preflight, &candidate);
            if (!NT_SUCCESS(status)) __leave;
            SetLongFlag(Fcb->Flags, FCB_DELETE_PENDING);
        } else ClearLongFlag(Fcb->Flags, FCB_DELETE_PENDING);
        Context->FileObject->DeletePending = Delete;
        status = STATUS_SUCCESS;
    } __finally {
        Ext4MetaTxDestroy(&preflight);
        if (scratch) Ext2FreePool(scratch, 'uT4E');
        ExReleaseResourceLite(&Fcb->MainResource);
        ExReleaseResourceLite(&vcb->MainResource);
    }
    return status;
}

NTSTATUS Ext4UnlinkFinalTx(PEXT2_IRP_CONTEXT Context, PEXT2_FCB Fcb)
{
    PEXT2_VCB vcb = Fcb->Vcb;
    PEXT2_MCB mcb = Fcb->Mcb, parent = mcb->Parent;
    PEXT2_FCB parentFcb = NULL;
    EXT4_META_TX tx = {0};
    struct inode node, directory;
    UCHAR *scratch = NULL, *image, name[255];
    ULONG bytes, blocks, i, offset, position = MAXULONG;
    ULONGLONG source = 0, home;
    LARGE_INTEGER now;
    NTSTATUS status = STATUS_NOT_SUPPORTED;
    BOOLEAN volumeLock = FALSE, parentLock = FALSE, fileLock = FALSE;
    if (!parent || Fcb->OpenHandleCount || !Ext4DeletableInodeAllowed(Fcb->Inode)) return status;
    __try {
        ExAcquireResourceExclusiveLite(&vcb->MainResource, TRUE);
        volumeLock = TRUE;
        ExAcquireResourceExclusiveLite(&vcb->FcbLock, TRUE);
        parentFcb = parent->Fcb;
        if (!parentFcb) parentFcb = Ext2AllocateFcb(vcb, parent);
        if (parentFcb) Ext2ReferXcb(&parentFcb->ReferenceCount);
        ExReleaseResourceLite(&vcb->FcbLock);
        if (!parentFcb) { status = STATUS_INSUFFICIENT_RESOURCES; __leave; }
        ExAcquireResourceExclusiveLite(&parentFcb->MainResource, TRUE);
        parentLock = TRUE;
        ExAcquireResourceExclusiveLite(&Fcb->MainResource, TRUE);
        fileLock = TRUE;
        if (!vcb->VolumeTx || Fcb->OpenHandleCount || !FlagOn(Fcb->Flags, FCB_DELETE_PENDING)) __leave;
        /* Disposition authorized the directory against the requesting token.
         * Cleanup may execute after impersonation has ended. */
        if ((parent->Inode.i_flags != EXT4_EXTENTS_FL &&
             (parent->Inode.i_flags != (EXT4_EXTENTS_FL | EXT4_INDEX_FL) || !S_ISREG(Fcb->Inode->i_mode))) ||
            parent->Inode.i_file_acl || parent->Inode.i_needs_acl ||
            parent->Inode.i_size <= 0 || parent->Inode.i_size % vcb->BlockSize ||
            parent->Inode.i_size / vcb->BlockSize > 1024) __leave;
        scratch = Ext2AllocatePool(NonPagedPool, vcb->BlockSize, 'uT4E');
        if (!scratch) { status = STATUS_INSUFFICIENT_RESOURCES; __leave; }
        status = EmptyDirectory(Fcb, scratch);
        if (!NT_SUCCESS(status)) __leave;
        if (!MmCanFileBeTruncated(&Fcb->SectionObject, NULL)) { status = STATUS_USER_MAPPED_FILE; __leave; }
        status = Ext4NamespaceName(&mcb->ShortName, name, &bytes);
        if (!NT_SUCCESS(status)) __leave;
        if (!CcPurgeCacheSection(&parentFcb->SectionObject, NULL, 0, FALSE)) {
            status = STATUS_USER_MAPPED_FILE; __leave;
        }
        blocks = (ULONG)(parent->Inode.i_size / vcb->BlockSize);
        if (FlagOn(parent->Inode.i_flags, EXT4_INDEX_FL)) {
            status = Ext4FindIndexedEntry(vcb, &parent->Inode, name, bytes,
                Fcb->Inode->i_ino, &source, &position);
            if (!NT_SUCCESS(status)) __leave;
        } else for (i = 0; i < blocks; ++i) {
            ULONG limit = vcb->BlockSize;
            status = Ext4DirectoryBlockHome(&parent->Inode, i, &home);
            if (!NT_SUCCESS(status)) __leave;
            if (!Ext4VolumeDataBlock(vcb->VolumeTx, home)) { status = STATUS_DISK_CORRUPT_ERROR; __leave; }
            status = Ext4RawVolumeRead(vcb, home, scratch);
            if (NT_SUCCESS(status)) status = Ext4ValidateDirectoryBlock(&parent->Inode, scratch);
            if (!NT_SUCCESS(status)) __leave;
            if (ext4_has_metadata_csum(&vcb->sb)) limit -= sizeof(struct ext4_dir_entry_tail);
            for (offset = 0; offset < limit;) {
                struct ext4_dir_entry_2 *de = (struct ext4_dir_entry_2 *)(scratch + offset);
                if (de->inode == Fcb->Inode->i_ino && de->name_len == bytes &&
                    RtlCompareMemory(de->name, name, bytes) == bytes) {
                    if (source) { status = STATUS_DISK_CORRUPT_ERROR; __leave; }
                    source = home; position = offset;
                }
                offset += de->rec_len;
            }
        }
        if (!source) { status = STATUS_FILE_DELETED; __leave; }
        status = Ext4MetaTxInit(&tx, vcb, 128);
        if (!NT_SUCCESS(status)) __leave;
        node = *Fcb->Inode; directory = parent->Inode;
        status = Ext4StageTruncateTx(&tx, &node, 0);
        if (NT_SUCCESS(status)) status = FreeInode(&tx, &node);
        if (!NT_SUCCESS(status)) __leave;
        status = Ext4MetaTxBlock(&tx, source, &image);
        if (!NT_SUCCESS(status)) __leave;
        ((struct ext4_dir_entry_2 *)(image + position))->inode = 0;
        ext4_dirent_csum_set(&parent->Inode, (struct ext4_dir_entry *)image);
        KeQuerySystemTime(&now);
        Ext2SetInodeTime(&now, &directory.i_mtime, &directory.i_mtime_extra);
        directory.i_ctime = directory.i_mtime; directory.i_ctime_extra = directory.i_mtime_extra;
        node.i_nlink = 0; node.i_dtime = directory.i_mtime;
        if (S_ISDIR(node.i_mode)) {
            if (directory.i_nlink <= 2) { status = STATUS_DISK_CORRUPT_ERROR; __leave; }
            --directory.i_nlink;
        }
        status = Ext4MetaTxInode(&tx, &node);
        if (NT_SUCCESS(status)) status = Ext4MetaTxInode(&tx, &directory);
        if (NT_SUCCESS(status)) status = Ext4MetaTxCommit(&tx, NULL, 0);
        if (!NT_SUCCESS(status)) __leave;
        *Fcb->Inode = node; parent->Inode = directory;
        SetLongFlag(mcb->Flags, MCB_FILE_DELETED);
        ClearLongFlag(Fcb->Flags, FCB_DELETE_PENDING);
        Context->FileObject->DeletePending = FALSE;
        Fcb->Header.FileSize.QuadPart = Fcb->Header.AllocationSize.QuadPart = Fcb->Header.ValidDataLength.QuadPart = 0;
        Ext2RemoveMcb(vcb, mcb);
    } __finally {
        Ext4MetaTxDestroy(&tx);
        if (scratch) Ext2FreePool(scratch, 'uT4E');
        if (fileLock) ExReleaseResourceLite(&Fcb->MainResource);
        if (parentLock) ExReleaseResourceLite(&parentFcb->MainResource);
        if (parentFcb) Ext2ReleaseFcb(parentFcb);
        if (volumeLock) ExReleaseResourceLite(&vcb->MainResource);
    }
    return status;
}
