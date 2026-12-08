/* SPDX-License-Identifier: GPL-2.0-only */
#pragma once
#include "ext4meta_tx.h"

/* Call with the volume resource held exclusively. Allocations stay private
 * until the caller submits the metadata batch with its initialized data. */
NTSTATUS Ext4AllocateRun(PEXT2_VCB Vcb, EXT4_META_TX *Transaction, ULONG Wanted,
                        PULONGLONG Home, PULONG Count);
NTSTATUS Ext4FreeRun(PEXT2_VCB Vcb, EXT4_META_TX *Transaction, ULONGLONG Home, ULONG Count);
NTSTATUS Ext4InsertInitializedExtent(struct inode *Candidate, ULONG Logical, ULONG Count, ULONGLONG Home);
NTSTATUS Ext4CommitGrowingWrite(PEXT2_VCB Vcb, struct inode *Candidate,
        ULONGLONG Offset, ULONG Length, const UCHAR *Buffer, ULONGLONG OriginalSize);
NTSTATUS Ext4PreallocateFileTx(PEXT2_VCB Vcb, struct inode *Candidate, ULONGLONG Allocation);
NTSTATUS Ext4StagePreallocateTx(EXT4_META_TX *Transaction, struct inode *Candidate, ULONGLONG Allocation);
