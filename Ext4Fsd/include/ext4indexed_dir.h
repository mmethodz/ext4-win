/* SPDX-License-Identifier: GPL-2.0-only */
#pragma once

/* A bounded, depth-zero htree lookup for removing an existing entry. The
 * index is validated and retained byte for byte. Caller owns the volume lock. */
NTSTATUS Ext4FindIndexedEntry(PEXT2_VCB Vcb, struct inode *Directory,
    const UCHAR *Name, ULONG Bytes, ULONG Inode, ULONGLONG *Home, PULONG Position);

/* Validate all leaves and select existing space in the Linux-routed leaf.
 * Does not split, allocate, modify the index, or begin a transaction. */
NTSTATUS Ext4FindIndexedSlot(PEXT2_VCB Vcb, struct inode *Directory,
    const UCHAR *Name, ULONG Bytes, ULONGLONG *Home, PULONG Position, PBOOLEAN Split);
