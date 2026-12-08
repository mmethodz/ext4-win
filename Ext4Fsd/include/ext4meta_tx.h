/* SPDX-License-Identifier: GPL-2.0-only */
#pragma once
#include "ext4tx.h"

typedef struct _EXT4_META_ENTRY EXT4_META_ENTRY;
typedef struct _EXT4_META_TX {
    PEXT2_VCB Vcb;
    EXT4_TX_BLOCK *Rows;
    EXT4_META_ENTRY *Entries;
    ULONG Count;
    ULONG Capacity;
    NTSTATUS Status;
    BOOLEAN Committed;
    BOOLEAN InodeCacheWrite;
} EXT4_META_TX;

/* The caller holds Vcb->MainResource exclusively through Destroy, including
 * exception unwinding. All returned images belong to this transaction. */
NTSTATUS Ext4MetaTxInit(EXT4_META_TX *Tx, PEXT2_VCB Vcb, ULONG Capacity);
NTSTATUS Ext4MetaTxBlock(EXT4_META_TX *Tx, ULONGLONG Home, PUCHAR *Image);
NTSTATUS Ext4MetaTxInode(EXT4_META_TX *Tx, struct inode *Candidate);
NTSTATUS Ext4MetaTxCommit(EXT4_META_TX *Tx, const EXT4_TX_BLOCK *Data, ULONG DataCount);
VOID Ext4MetaTxDestroy(EXT4_META_TX *Tx);
