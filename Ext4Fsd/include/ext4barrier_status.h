/* SPDX-License-Identifier: GPL-2.0-only */
/* Shared by the kernel transaction writer and the Windows user-mode formatter.
 * The includer supplies ntddscsi.h and Windows fixed-size integer types. */
#pragma once

static __inline BOOLEAN Ext4AtaBarrierGood(UCHAR Status, ULONG TransferBytes)
{
    return TransferBytes == 0 && (Status & (0x80 | 0x20 | 0x08 | 0x01)) == 0 &&
           (Status & 0x40) != 0;
}

typedef enum {
    Ext4ScsiBarrierGood,
    Ext4ScsiBarrierInvalid,
    Ext4ScsiBarrierFailed
} EXT4_SCSI_BARRIER_RESULT;

static __inline EXT4_SCSI_BARRIER_RESULT Ext4ScsiBarrierResult(
    const VOID *Packet, ULONG Returned, ULONG Capacity)
{
    const SCSI_PASS_THROUGH *command = (const SCSI_PASS_THROUGH *)Packet;
    const UCHAR *bytes = (const UCHAR *)Packet;
    ULONG i;
    if (!Packet || Capacity < sizeof(*command) || Returned < sizeof(*command) || Returned > Capacity)
        return Ext4ScsiBarrierInvalid;
    if (command->Length != sizeof(*command) || command->CdbLength != 10 ||
        command->Cdb[0] != 0x35 || command->DataIn != SCSI_IOCTL_DATA_UNSPECIFIED ||
        command->DataBufferOffset || command->DataTransferLength ||
        command->SenseInfoOffset != sizeof(*command) ||
        command->SenseInfoLength > Capacity - sizeof(*command) ||
        command->SenseInfoLength > Returned - sizeof(*command))
        return Ext4ScsiBarrierInvalid;
    /* Whole-LUN synchronous cache flush, with IMMED, address, count and control zero. */
    for (i = 1; i < sizeof(command->Cdb); ++i)
        if (command->Cdb[i]) return Ext4ScsiBarrierInvalid;
    if (command->ScsiStatus != 0) return Ext4ScsiBarrierFailed;
    for (i = 0; i < command->SenseInfoLength; ++i)
        if (bytes[sizeof(*command) + i]) return Ext4ScsiBarrierFailed;
    return Ext4ScsiBarrierGood;
}
