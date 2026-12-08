/* SPDX-License-Identifier: GPL-2.0-only */
#pragma once
NTSTATUS Ext4SetDispositionTx(PEXT2_IRP_CONTEXT Context, PEXT2_FCB Fcb, BOOLEAN Delete);
NTSTATUS Ext4UnlinkFinalTx(PEXT2_IRP_CONTEXT Context, PEXT2_FCB Fcb);
