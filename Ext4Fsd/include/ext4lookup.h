/* SPDX-License-Identifier: GPL-2.0-only */
#pragma once

int ext3_dirhash(const char *Name, int Bytes, struct dx_hash_info *Info);

/* STATUS_SUCCESS is a validated exact-byte hit. STATUS_NOT_FOUND retains the
 * full case-fold/ambiguity scan. Confirmed bad checksums return corruption. */
NTSTATUS Ext4LookupIndexedExact(PEXT2_IRP_CONTEXT Context, PEXT2_VCB Vcb,
    PEXT2_MCB Parent, const UCHAR *Name, ULONG Bytes, PULONG Inode);
