/* SPDX-License-Identifier: GPL-2.0-only */
#pragma once

NTSTATUS Ext4AttachInodeAccess(PEXT2_FCB Fcb);
VOID Ext4DetachInodeAccess(PEXT2_FCB Fcb);
PFILE_LOCK Ext4FileLocks(PEXT2_FCB Fcb);
POPLOCK Ext4FileOplock(PEXT2_FCB Fcb);
ULONG Ext4FileOpenCount(PEXT2_FCB Fcb);
ULONG Ext4FileWriterCount(PEXT2_FCB Fcb);
NTSTATUS Ext4CheckFileShare(PEXT2_FCB Fcb, ACCESS_MASK DesiredAccess,
    ULONG ShareAccess, PFILE_OBJECT FileObject);
VOID Ext4RemoveFileShare(PEXT2_FCB Fcb, PFILE_OBJECT FileObject);
