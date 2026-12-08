/* SPDX-License-Identifier: GPL-2.0-only */
#pragma once
/* Requires an exclusive mount with initialized geometry, group and volume
 * caches and no root/file objects. Successful return means durable clean disk
 * state and reloaded metadata. Only the writable format allowlist is admitted. */
NTSTATUS Ext4RecoverVolumeJournal(PEXT2_IRP_CONTEXT IrpContext, PEXT2_VCB Vcb);
NTSTATUS Ext4PurgeMountMetadata(PEXT2_VCB Vcb);
