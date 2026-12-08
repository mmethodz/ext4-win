/* SPDX-License-Identifier: GPL-2.0-only */
#pragma once

/* Caller holds Vcb->MainResource and Parent->MainResource exclusively and
 * authorizes write/search in Parent. This operation creates an empty regular
 * file in a supported leaf-extent directory. Indexed creation requires existing
 * space in the validated depth-zero htree's routed leaf; it never splits. */
NTSTATUS Ext4CreateRegularTx(PEXT2_VCB Vcb, PEXT2_FCB Parent,
    const UNICODE_STRING *Name, ULONG Uid, ULONG Gid);
NTSTATUS Ext4CreateDirectoryTx(PEXT2_VCB Vcb, PEXT2_FCB Parent,
    const UNICODE_STRING *Name, ULONG Uid, ULONG Gid);

NTSTATUS Ext4DirectoryBlockHome(struct inode *Directory, ULONG Logical, ULONGLONG *Home);
NTSTATUS Ext4ValidateDirectoryBlock(struct inode *Directory, const UCHAR *Image);
NTSTATUS Ext4NamespaceName(const UNICODE_STRING *Name, UCHAR Utf8[255], ULONG *Bytes);
