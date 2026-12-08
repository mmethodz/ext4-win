/* SPDX-License-Identifier: GPL-2.0-only */
#include "ext2fs.h"
#include "ext4open.h"
#include "ext4meta_tx.h"
#include "ext4namespace_tx.h"
#include "ext4volume_tx.h"
#include "ext4rename_tx.h"

static VOID FreeName(PUNICODE_STRING Name)
{
    if (Name->Buffer) {
        DEC_MEM_COUNT(PS_MCB_NAME, Name->Buffer, Name->MaximumLength);
        Ext2FreePool(Name->Buffer, EXT2_FNAME_MAGIC);
    }
}

static NTSTATUS RenameTarget(PEXT2_IRP_CONTEXT Context, PEXT2_MCB Parent, PUNICODE_STRING Name)
{
    PIRP irp = Context->Irp;
    PIO_STACK_LOCATION sp = IoGetCurrentIrpStackLocation(irp);
    PFILE_RENAME_INFORMATION info = irp->AssociatedIrp.SystemBuffer;
    PFILE_OBJECT target = sp->Parameters.SetFile.FileObject;
    ULONG bytes = sp->Parameters.SetFile.Length, prefix = 0, i;
    if (!info || bytes < FIELD_OFFSET(FILE_RENAME_INFORMATION, FileName) || info->ReplaceIfExists ||
        sp->Parameters.SetFile.ReplaceIfExists || !info->FileNameLength ||
        info->FileNameLength > bytes - FIELD_OFFSET(FILE_RENAME_INFORMATION, FileName) ||
        info->FileNameLength > MAXUSHORT || (info->FileNameLength & 1))
        return STATUS_INVALID_PARAMETER;
    if (sp->Parameters.SetFile.FileInformationClass == FileRenameInformationEx && info->Flags)
        return STATUS_NOT_SUPPORTED;
    if (target) {
        PEXT2_FCB directory = target->FsContext;
        if (!directory || directory->Identifier.Type != EXT2FCB ||
            directory->Mcb != Parent || directory->Vcb != Context->Fcb->Vcb)
            return STATUS_NOT_SAME_DEVICE;
    } else if (info->RootDirectory) return STATUS_NOT_SUPPORTED;
    for (i = 0; i < info->FileNameLength / sizeof(WCHAR); ++i)
        if (info->FileName[i] == L'\\') prefix = (i + 1) * sizeof(WCHAR);
    if (prefix && !target) {
        UNICODE_STRING supplied;
        supplied.Buffer = info->FileName;
        supplied.Length = supplied.MaximumLength = (USHORT)prefix;
        if (supplied.Length > sizeof(WCHAR) && supplied.Buffer[prefix / 2 - 1] == L'\\')
            supplied.Length -= sizeof(WCHAR);
        if (!RtlEqualUnicodeString(&supplied, &Parent->FullName, TRUE))
            return STATUS_NOT_SAME_DEVICE;
    }
    Name->Buffer = info->FileName + prefix / sizeof(WCHAR);
    Name->Length = Name->MaximumLength = (USHORT)(info->FileNameLength - prefix);
    return STATUS_SUCCESS;
}

NTSTATUS Ext4RenameRegularTx(PEXT2_IRP_CONTEXT Context, PEXT2_FCB Fcb)
{
    PEXT2_VCB vcb = Fcb->Vcb;
    PEXT2_MCB mcb = Fcb->Mcb, parent;
    PEXT2_FCB parentFcb = NULL;
    EXT4_META_TX tx = {0};
    EXT2_IRP_CONTEXT subject = {0};
    struct inode node, directory;
    UNICODE_STRING name = {0}, shortName = {0}, fullName = {0};
    struct dentry *entry = NULL;
    UCHAR oldName[255], newName[255], *scratch = NULL, *image;
    ULONG oldBytes, newBytes, role, blocks, i, offset, position = MAXULONG;
    ULONGLONG source = 0, home;
    LARGE_INTEGER now;
    NTSTATUS status;
    BOOLEAN volumeLock = FALSE, parentLock = FALSE, fileLock = FALSE;
    if (!Context->FileObject || !Context->FileObject->DeleteAccess || !vcb->VolumeTx ||
        !mcb || !mcb->Parent || !mcb->de || Context->Ccb->SymLink)
        return STATUS_ACCESS_DENIED;
    parent = mcb->Parent;
    role = Ext4CaptureCurrentRole(&subject.ReaderIds);
    if (!role) return STATUS_ACCESS_DENIED;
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
        if (!vcb->VolumeTx || !IsMounted(vcb) || IsFileDeleted(mcb) ||
            !Ext4WritableInodeAllowed(Fcb->Inode) || !S_ISDIR(parent->Inode.i_mode) ||
            parent->Inode.i_flags != EXT4_EXTENTS_FL || parent->Inode.i_file_acl ||
            parent->Inode.i_needs_acl || (parent->Inode.i_mode & 01000) ||
            parent->Inode.i_size <= 0 || parent->Inode.i_size % vcb->BlockSize) {
            status = STATUS_NOT_SUPPORTED; __leave;
        }
        if (role != EXT2_ROLE_ROOT && !Ext2ReaderAllowed(&subject, &parent->Inode, 3)) {
            status = STATUS_ACCESS_DENIED; __leave;
        }
        status = RenameTarget(Context, parent, &name);
        if (!NT_SUCCESS(status)) __leave;
        status = Ext4NamespaceName(&name, newName, &newBytes);
        if (!NT_SUCCESS(status)) __leave;
        status = Ext4NamespaceName(&mcb->ShortName, oldName, &oldBytes);
        if (!NT_SUCCESS(status)) __leave;
        if (oldBytes == newBytes && RtlCompareMemory(oldName, newName, oldBytes) == oldBytes) {
            status = STATUS_SUCCESS; __leave;
        }
        if (!Ext2BuildName(&shortName, &name, NULL) || !Ext2BuildName(&fullName, &name, &parent->FullName)) {
            status = STATUS_INSUFFICIENT_RESOURCES; __leave;
        }
        entry = Ext2BuildEntry(vcb, parent, &name);
        scratch = Ext2AllocatePool(NonPagedPool, vcb->BlockSize, 'rT4E');
        if (!entry || !scratch) { status = STATUS_INSUFFICIENT_RESOURCES; __leave; }
        blocks = (ULONG)(parent->Inode.i_size / vcb->BlockSize);
        if (!blocks || blocks > 1024) { status = STATUS_NOT_SUPPORTED; __leave; }
        for (i = 0; i < blocks; ++i) {
            ULONG limit = vcb->BlockSize;
            status = Ext4DirectoryBlockHome(&parent->Inode, i, &home);
            if (!NT_SUCCESS(status)) __leave;
            if (!Ext4VolumeDataBlock(vcb->VolumeTx, home)) { status = STATUS_DISK_CORRUPT_ERROR; __leave; }
            status = Ext4RawVolumeRead(vcb, home, scratch);
            if (!NT_SUCCESS(status)) __leave;
            status = Ext4ValidateDirectoryBlock(&parent->Inode, scratch);
            if (!NT_SUCCESS(status)) __leave;
            if (ext4_has_metadata_csum(&vcb->sb)) limit -= sizeof(struct ext4_dir_entry_tail);
            for (offset = 0; offset < limit;) {
                struct ext4_dir_entry_2 *de = (struct ext4_dir_entry_2 *)(scratch + offset);
                BOOLEAN sameSource = de->inode &&
                    Ext4Utf8NamesEqual(de->name, de->name_len, oldName, oldBytes);
                BOOLEAN original = sameSource && de->inode == Fcb->Inode->i_ino;
                if (sameSource && !original) { status = STATUS_OBJECT_NAME_COLLISION; __leave; }
                if (de->inode &&
                    Ext4Utf8NamesEqual(de->name, de->name_len, newName, newBytes) && !original) {
                    status = STATUS_OBJECT_NAME_COLLISION; __leave;
                }
                if (original) {
                    if (source) { status = STATUS_DISK_CORRUPT_ERROR; __leave; }
                    if (de->file_type != EXT4_FT_REG_FILE || ((8 + newBytes + 3) & ~3u) > de->rec_len) {
                        status = STATUS_NOT_SUPPORTED; __leave;
                    }
                    source = home; position = offset;
                }
                offset += de->rec_len;
            }
        }
        if (!source) { status = STATUS_FILE_DELETED; __leave; }
        status = Ext4MetaTxInit(&tx, vcb, 3);
        if (!NT_SUCCESS(status)) __leave;
        status = Ext4MetaTxBlock(&tx, source, &image);
        if (!NT_SUCCESS(status)) __leave;
        {
            struct ext4_dir_entry_2 *de = (struct ext4_dir_entry_2 *)(image + position);
            RtlZeroMemory(de->name, de->rec_len - 8);
            de->name_len = (UCHAR)newBytes;
            RtlCopyMemory(de->name, newName, newBytes);
            ext4_dirent_csum_set(&parent->Inode, (struct ext4_dir_entry *)image);
        }
        node = *Fcb->Inode; directory = parent->Inode;
        KeQuerySystemTime(&now);
        Ext2SetInodeTime(&now, &node.i_ctime, &node.i_ctime_extra);
        Ext2SetInodeTime(&now, &directory.i_mtime, &directory.i_mtime_extra);
        Ext2SetInodeTime(&now, &directory.i_ctime, &directory.i_ctime_extra);
        status = Ext4MetaTxInode(&tx, &node);
        if (NT_SUCCESS(status)) status = Ext4MetaTxInode(&tx, &directory);
        if (NT_SUCCESS(status)) status = Ext4MetaTxCommit(&tx, NULL, 0);
        if (!NT_SUCCESS(status)) __leave;
        Ext2NotifyReportChange(Context, vcb, mcb, FILE_NOTIFY_CHANGE_FILE_NAME, FILE_ACTION_RENAMED_OLD_NAME);
        *Fcb->Inode = node; parent->Inode = directory;
        {
            UNICODE_STRING old = mcb->ShortName;
            mcb->ShortName = shortName; shortName = old;
            old = mcb->FullName; mcb->FullName = fullName; fullName = old;
            {
                char *oldText = mcb->de->d_name.name;
                mcb->de->d_name = entry->d_name;
                entry->d_name.name = oldText;
            }
        }
        parent->LastWriteTime = Ext2GetInodeTime(directory.i_mtime, directory.i_mtime_extra);
        Ext2NotifyReportChange(Context, vcb, mcb, FILE_NOTIFY_CHANGE_FILE_NAME, FILE_ACTION_RENAMED_NEW_NAME);
    } __finally {
        Ext4MetaTxDestroy(&tx);
        if (scratch) Ext2FreePool(scratch, 'rT4E');
        if (entry) Ext2FreeEntry(entry);
        FreeName(&shortName); FreeName(&fullName);
        if (fileLock) ExReleaseResourceLite(&Fcb->MainResource);
        if (parentLock) ExReleaseResourceLite(&parentFcb->MainResource);
        if (parentFcb) Ext2ReleaseFcb(parentFcb);
        if (volumeLock) ExReleaseResourceLite(&vcb->MainResource);
    }
    return status;
}
