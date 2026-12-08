// SPDX-License-Identifier: GPL-2.0-only
#pragma once
#include <ntddscsi.h>
#include "ext4barrier_status.h"

namespace nativeformatbarrier {
enum class Transport { File, Ata, Scsi };

// Keep pass-through on the already identified disk handle, through its normal class filters.
inline bool Flush(HANDLE disk, Transport transport, DWORD& error) {
    if (!FlushFileBuffers(disk)) {
        error = GetLastError();
        return false;
    }
    if (transport == Transport::File) return true;
    DWORD returned = 0;
    if (transport == Transport::Ata) {
        ATA_PASS_THROUGH_EX command{};
        command.Length = sizeof(command);
        command.AtaFlags = ATA_FLAGS_DRDY_REQUIRED | ATA_FLAGS_48BIT_COMMAND;
        command.TimeOutValue = 60;
        command.CurrentTaskFile[6] = 0xea;  // FLUSH CACHE EXT
        if (!DeviceIoControl(disk, IOCTL_ATA_PASS_THROUGH, &command, sizeof(command),
                             &command, sizeof(command), &returned, nullptr)) {
            error = GetLastError();
            return false;
        }
        if (returned == sizeof(command) && command.Length == sizeof(command) &&
            command.DataBufferOffset == 0 && Ext4AtaBarrierGood(command.CurrentTaskFile[6], command.DataTransferLength))
            return true;
    } else {
        struct Packet { SCSI_PASS_THROUGH header; UCHAR sense[64]; } packet{};
        packet.header.Length = sizeof(packet.header);
        packet.header.ScsiStatus = 0xff;  // An untouched status is never an acknowledgement.
        packet.header.CdbLength = 10;
        packet.header.SenseInfoLength = sizeof(packet.sense);
        packet.header.SenseInfoOffset = FIELD_OFFSET(Packet, sense);
        packet.header.DataIn = SCSI_IOCTL_DATA_UNSPECIFIED;
        packet.header.TimeOutValue = 60;
        packet.header.Cdb[0] = 0x35;  // SYNCHRONIZE CACHE(10), entire LUN, wait for completion.
        if (!DeviceIoControl(disk, IOCTL_SCSI_PASS_THROUGH, &packet, sizeof(packet),
                             &packet, sizeof(packet), &returned, nullptr)) {
            error = GetLastError();
            return false;
        }
        if (Ext4ScsiBarrierResult(&packet, returned, sizeof(packet)) == Ext4ScsiBarrierGood)
            return true;
    }
    error = ERROR_IO_DEVICE;
    return false;
}

inline bool Probe(HANDLE disk, Transport& transport, DWORD& error) {
    STORAGE_PROPERTY_QUERY query{};
    query.PropertyId = StorageDeviceProperty;
    query.QueryType = PropertyStandardQuery;
    alignas(STORAGE_DEVICE_DESCRIPTOR) UCHAR bytes[1024]{};
    DWORD returned = 0;
    if (!DeviceIoControl(disk, IOCTL_STORAGE_QUERY_PROPERTY, &query, sizeof(query),
                         bytes, sizeof(bytes), &returned, nullptr)) {
        error = GetLastError();
        return false;
    }
    const auto* descriptor = reinterpret_cast<const STORAGE_DEVICE_DESCRIPTOR*>(bytes);
    error = ERROR_NOT_SUPPORTED;
    if (returned < sizeof(*descriptor) || descriptor->Size < sizeof(*descriptor) ||
        descriptor->Version < sizeof(*descriptor) || descriptor->DeviceType != 0 || descriptor->RemovableMedia)
        return false;
    Transport verified;
    switch (descriptor->BusType) {
    case BusTypeAta: case BusTypeSata: verified = Transport::Ata; break;
    // On fixed NVMe namespaces the inbox StorNVMe driver translates this
    // synchronous SCSI command to an NVMe Flush. Geometry is checked by the caller.
    case BusTypeUsb: case BusTypeScsi: case BusTypeSas: case BusTypeNvme: verified = Transport::Scsi; break;
    default: return false;
    }
    if (!Flush(disk, verified, error)) return false;
    transport = verified;
    error = ERROR_SUCCESS;
    return true;
}
}
