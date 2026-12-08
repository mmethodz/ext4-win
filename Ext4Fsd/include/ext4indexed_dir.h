/* SPDX-License-Identifier: GPL-2.0-only */
#pragma once

/* A bounded, depth-zero htree lookup for removing an existing entry. The
 * index is validated and retained byte for byte. Caller owns the volume lock. */
NTSTATUS Ext4FindIndexedEntry(PEXT2_VCB Vcb, struct inode *Directory,
    const UCHAR *Name, ULONG Bytes, ULONG Inode, ULONGLONG *Home, PULONG Position);
