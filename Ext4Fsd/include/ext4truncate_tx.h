/* SPDX-License-Identifier: GPL-2.0-only */
#pragma once
#include "ext4meta_tx.h"
NTSTATUS Ext4StageTruncateTx(EXT4_META_TX *Transaction, struct inode *Candidate, ULONGLONG Size);
NTSTATUS Ext4StageZeroRangeTx(EXT4_META_TX *Transaction, struct inode *Inode,
                            ULONGLONG From, ULONGLONG To);
NTSTATUS Ext4SetEndOfFileTx(PEXT2_IRP_CONTEXT IrpContext, PEXT2_VCB Vcb,
                          PEXT2_FCB Fcb, LONGLONG Size);
NTSTATUS Ext4TrimAllocationTx(PEXT2_IRP_CONTEXT IrpContext, PEXT2_VCB Vcb,
                            PEXT2_FCB Fcb, LONGLONG Allocation);
NTSTATUS Ext4OverwriteFileTx(PEXT2_IRP_CONTEXT IrpContext, PEXT2_VCB Vcb,
                            PEXT2_FCB Fcb, LONGLONG Allocation);
