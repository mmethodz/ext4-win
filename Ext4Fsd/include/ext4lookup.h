/* SPDX-License-Identifier: GPL-2.0-only */
#pragma once

int ext3_dirhash(const char *Name, int Bytes, struct dx_hash_info *Info);

/* STATUS_SUCCESS is a validated exact-byte hit. STATUS_NOT_FOUND retains the
 * full case-fold/ambiguity scan. Confirmed bad checksums return corruption. */
NTSTATUS Ext4LookupIndexedExact(PEXT2_IRP_CONTEXT Context, PEXT2_VCB Vcb,
    PEXT2_MCB Parent, const UCHAR *Name, ULONG Bytes, PULONG Inode);

/* A successful target is a counted UTF-16 volume-relative or parent-relative
 * path. The caller frees Target->Buffer with Ext2FreePool(..., 'NL2E'). */
NTSTATUS Ext4ReadSymlinkTarget(PEXT2_IRP_CONTEXT Context, PEXT2_VCB Vcb,
    PEXT2_MCB Mcb, PUNICODE_STRING Target);
NTSTATUS Ext4ResolveSymlink(PEXT2_IRP_CONTEXT Context, PEXT2_VCB Vcb,
    PEXT2_MCB Parent, PEXT2_MCB Mcb, ULONG Linkdep, PEXT2_MCB *Target);
BOOLEAN Ext4SymlinkDirectoryForHandle(PEXT2_IRP_CONTEXT Context, PEXT2_VCB Vcb,
    PEXT2_CCB Ccb, PEXT2_MCB Parent, PUNICODE_STRING Name, PEXT2_MCB *Entry);
