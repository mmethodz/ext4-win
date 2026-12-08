/* SPDX-License-Identifier: GPL-2.0-only */
#include "ext2fs.h"

/* Namespace entries keep separate cached FCBs for now. Sharing and byte-range
 * locking belong to the inode, including while its first pathname is closed. */
typedef struct _EXT4_INODE_ACCESS {
    volatile LONG References;
    EX_PUSH_LOCK ShareLock;
    SHARE_ACCESS Shares;
    FILE_LOCK Locks;
    OPLOCK Oplock;
} EXT4_INODE_ACCESS;

NTSTATUS Ext4AttachInodeAccess(PEXT2_FCB Fcb)
{
    PEXT2_VCB vcb = Fcb->Vcb;
    PLIST_ENTRY link;
    EXT4_INODE_ACCESS *access;
    ASSERT(ExIsResourceAcquiredExclusiveLite(&vcb->FcbLock));
    if (!S_ISREG(Fcb->Inode->i_mode)) return STATUS_SUCCESS;
    for (link = vcb->FcbList.Flink; link != &vcb->FcbList; link = link->Flink) {
        PEXT2_FCB other = CONTAINING_RECORD(link, EXT2_FCB, Next);
        if (other->InodeAccess && other->Inode->i_ino == Fcb->Inode->i_ino &&
            other->Inode->i_generation == Fcb->Inode->i_generation) {
            Fcb->InodeAccess = other->InodeAccess;
            InterlockedIncrement(&Fcb->InodeAccess->References);
            return STATUS_SUCCESS;
        }
    }
    access = Ext2AllocatePool(NonPagedPool, sizeof(*access), 'aI4E');
    if (!access) return STATUS_INSUFFICIENT_RESOURCES;
    RtlZeroMemory(access, sizeof(*access));
    access->References = 1;
    FsRtlInitializeFileLock(&access->Locks, NULL, NULL);
    FsRtlInitializeOplock(&access->Oplock);
    Fcb->InodeAccess = access;
    return STATUS_SUCCESS;
}

VOID Ext4DetachInodeAccess(PEXT2_FCB Fcb)
{
    EXT4_INODE_ACCESS *access = Fcb->InodeAccess;
    Fcb->InodeAccess = NULL;
    if (access && !InterlockedDecrement(&access->References)) {
        FsRtlUninitializeFileLock(&access->Locks);
        FsRtlUninitializeOplock(&access->Oplock);
        Ext2FreePool(access, 'aI4E');
    }
}

PFILE_LOCK Ext4FileLocks(PEXT2_FCB Fcb)
{
    return Fcb->InodeAccess ? &Fcb->InodeAccess->Locks : &Fcb->FileLockAnchor;
}

POPLOCK Ext4FileOplock(PEXT2_FCB Fcb)
{
    return Fcb->InodeAccess ? &Fcb->InodeAccess->Oplock : &Fcb->Oplock;
}

ULONG Ext4FileOpenCount(PEXT2_FCB Fcb)
{
    EXT4_INODE_ACCESS *access = Fcb->InodeAccess;
    ULONG count;
    if (!access) return Fcb->OpenHandleCount;
    KeEnterCriticalRegion();
    ExAcquirePushLockShared(&access->ShareLock);
    count = access->Shares.OpenCount;
    ExReleasePushLockShared(&access->ShareLock);
    KeLeaveCriticalRegion();
    return count;
}

ULONG Ext4FileWriterCount(PEXT2_FCB Fcb)
{
    EXT4_INODE_ACCESS *access = Fcb->InodeAccess;
    ULONG count;
    if (!access) return Fcb->ShareAccess.Writers;
    KeEnterCriticalRegion();
    ExAcquirePushLockShared(&access->ShareLock);
    count = access->Shares.Writers;
    ExReleasePushLockShared(&access->ShareLock);
    KeLeaveCriticalRegion();
    return count;
}

NTSTATUS Ext4CheckFileShare(PEXT2_FCB Fcb, ACCESS_MASK DesiredAccess,
    ULONG ShareAccess, PFILE_OBJECT FileObject)
{
    EXT4_INODE_ACCESS *access = Fcb->InodeAccess;
    PSHARE_ACCESS shares = access ? &access->Shares : &Fcb->ShareAccess;
    NTSTATUS status = STATUS_SUCCESS;
    if (access) {
        KeEnterCriticalRegion();
        ExAcquirePushLockExclusive(&access->ShareLock);
    }
    if (shares->OpenCount) status = IoCheckShareAccess(DesiredAccess, ShareAccess, FileObject, shares, TRUE);
    else IoSetShareAccess(DesiredAccess, ShareAccess, FileObject, shares);
    if (access) {
        ExReleasePushLockExclusive(&access->ShareLock);
        KeLeaveCriticalRegion();
    }
    return status;
}

VOID Ext4RemoveFileShare(PEXT2_FCB Fcb, PFILE_OBJECT FileObject)
{
    EXT4_INODE_ACCESS *access = Fcb->InodeAccess;
    if (access) {
        KeEnterCriticalRegion();
        ExAcquirePushLockExclusive(&access->ShareLock);
    }
    IoRemoveShareAccess(FileObject, access ? &access->Shares : &Fcb->ShareAccess);
    if (access) {
        ExReleasePushLockExclusive(&access->ShareLock);
        KeLeaveCriticalRegion();
    }
}
