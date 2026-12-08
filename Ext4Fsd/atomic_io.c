/* SPDX-License-Identifier: GPL-2.0-only */
#include "ext2fs.h"
#include "ext4atomic_io.h"
#include "ext4writemount.h"
#include "ext4lab_super.h"
#include <ntddscsi.h>

extern PEXT2_GLOBAL Ext2Global;

#define EXT4_ATOMIC_IO_TAG 'aI4E'

typedef struct {
    SCSI_PASS_THROUGH Command;
    UCHAR Sense[64];
} EXT4_SCSI_FLUSH_PACKET;

struct _EXT4_ATOMIC_IO {
    ERESOURCE Resource;
    PDEVICE_OBJECT Device;
    ULONGLONG PartitionBytes;
    ULONG Logical;
    ULONG Physical;
    UCHAR *Allocation;
    UCHAR *Buffer;
    volatile LONG References;
    STORAGE_BUS_TYPE BusType;
    STORAGE_DEVICE_NUMBER Number;
    BOOLEAN LabSuper;
#ifdef EXT4_LAB_512N_SUPER
    EXT2_SUPER_BLOCK LabSuperBase;
#endif
};

BOOLEAN Ext4AtomicLabSuper(EXT4_ATOMIC_IO *Io)
{
    return Io && Io->LabSuper;
}

/* Keep this request on the claimed disk's existing stack. In particular, never
 * bypass disk/partition filters by addressing an adapter or its port directly. */
static NTSTATUS FlushControl(EXT4_ATOMIC_IO *Io, ULONG Code, PVOID Command, ULONG Bytes, PULONG Returned)
{
    KEVENT event;
    IO_STATUS_BLOCK iosb = {STATUS_UNSUCCESSFUL, 0};
    PIRP irp;
    NTSTATUS status;
    KeInitializeEvent(&event, NotificationEvent, FALSE);
    irp = IoBuildDeviceIoControlRequest(Code, Io->Device,
        Command, Bytes, Command, Bytes, FALSE, &event, &iosb);
    if (!irp) return STATUS_INSUFFICIENT_RESOURCES;
    status = IoCallDriver(Io->Device, irp);
    if (status == STATUS_PENDING) {
        KeWaitForSingleObject(&event, Executive, KernelMode, FALSE, NULL);
        status = iosb.Status;
    } else if (NT_SUCCESS(status)) {
        status = iosb.Status;
    }
    *Returned = (ULONG)iosb.Information;
    return status;
}

static VOID FlushFailure(EXT4_ATOMIC_IO *Io, NTSTATUS Status, ULONG Stage,
    const VOID *Command, ULONG CommandBytes, ULONG Returned)
{
    struct {
        ULONG Stage, BusType, Disk, Partition, Returned;
        union {
            ATA_PASS_THROUGH_EX Ata;
            EXT4_SCSI_FLUSH_PACKET Scsi;
        } Command;
    } detail;
    PIO_ERROR_LOG_PACKET packet;
    ULONG bytes = FIELD_OFFSET(IO_ERROR_LOG_PACKET, DumpData) + sizeof(detail);
    C_ASSERT(FIELD_OFFSET(IO_ERROR_LOG_PACKET, DumpData) + sizeof(detail) <= 255);
    RtlZeroMemory(&detail, sizeof(detail));
    detail.Stage = Stage; detail.BusType = Io->BusType;
    detail.Disk = Io->Number.DeviceNumber; detail.Partition = Io->Number.PartitionNumber;
    detail.Returned = Returned;
    if (Command) RtlCopyMemory(&detail.Command, Command, min(CommandBytes, sizeof(detail.Command)));
    packet = IoAllocateErrorLogEntry(Ext2Global->DiskdevObject, (UCHAR)bytes);
    if (!packet) return;
    RtlZeroMemory(packet, bytes);
    packet->ErrorCode = IO_ERR_DRIVER_ERROR;
    packet->FinalStatus = Status;
    packet->UniqueErrorValue = 0xa4f10000u | Stage;
    packet->DumpDataSize = sizeof(detail);
    RtlCopyMemory(packet->DumpData, &detail, sizeof(detail));
    IoWriteErrorLogEntry(packet);
}

NTSTATUS Ext4AtomicFlush(EXT4_ATOMIC_IO *Io)
{
    KEVENT event;
    IO_STATUS_BLOCK iosb = {STATUS_UNSUCCESSFUL, 0};
    ATA_PASS_THROUGH_EX command;
    EXT4_SCSI_FLUSH_PACKET scsi;
    PIRP irp;
    NTSTATUS status;
    ULONG returned = 0, stage = 1;
    BOOLEAN ata;
    if (!Io) return STATUS_NOT_SUPPORTED;
    ata = Io->BusType == BusTypeAta || Io->BusType == BusTypeSata;
    KeEnterCriticalRegion();
    ExAcquireResourceExclusiveLite(&Io->Resource, TRUE);
    __try {
        /* Drain any upper disk/filter cache first. StorAHCI may acknowledge a
         * failed SYNCHRONIZE CACHE, so this is not our durability evidence. */
        KeInitializeEvent(&event, NotificationEvent, FALSE);
        irp = IoBuildSynchronousFsdRequest(IRP_MJ_FLUSH_BUFFERS, Io->Device,
            NULL, 0, NULL, &event, &iosb);
        if (!irp) { status = STATUS_INSUFFICIENT_RESOURCES; __leave; }
        status = IoCallDriver(Io->Device, irp);
        if (status == STATUS_PENDING) {
            KeWaitForSingleObject(&event, Executive, KernelMode, FALSE, NULL);
            status = iosb.Status;
        } else if (NT_SUCCESS(status)) status = iosb.Status;
        if (!NT_SUCCESS(status)) __leave;
        if (!ata) {
            stage = 4;
            RtlZeroMemory(&scsi, sizeof(scsi));
            scsi.Command.Length = sizeof(scsi.Command);
            scsi.Command.ScsiStatus = 0xff; /* Require an actual target response. */
            scsi.Command.CdbLength = 10;
            scsi.Command.SenseInfoLength = sizeof(scsi.Sense);
            scsi.Command.SenseInfoOffset = FIELD_OFFSET(EXT4_SCSI_FLUSH_PACKET, Sense);
            scsi.Command.DataIn = SCSI_IOCTL_DATA_UNSPECIFIED;
            scsi.Command.TimeOutValue = 60;
            scsi.Command.Cdb[0] = 0x35; /* SYNCHRONIZE CACHE(10), IMMED=0, all LBAs. */
            status = FlushControl(Io, IOCTL_SCSI_PASS_THROUGH, &scsi, sizeof(scsi), &returned);
            if (!NT_SUCCESS(status)) __leave;
            stage = 5;
            status = Ext4CheckScsiFlushResult(&scsi, returned, sizeof(scsi));
            __leave;
        }
        stage = 2;
        RtlZeroMemory(&command, sizeof(command));
        command.Length = sizeof(command);
        command.AtaFlags = ATA_FLAGS_DRDY_REQUIRED | ATA_FLAGS_48BIT_COMMAND;
        command.TimeOutValue = 60;
        command.CurrentTaskFile[6] = 0xea; /* FLUSH CACHE EXT, no data, no IMMED. */
        status = FlushControl(Io, IOCTL_ATA_PASS_THROUGH, &command, sizeof(command), &returned);
        if (!NT_SUCCESS(status)) __leave;
        stage = 3;
        if (returned != sizeof(command) || command.Length != sizeof(command) ||
            command.DataBufferOffset || command.DataTransferLength) {
            status = STATUS_DEVICE_DATA_ERROR; __leave;
        }
        status = Ext4CheckAtaFlushResult(command.CurrentTaskFile[6], command.DataTransferLength);
    } __finally {
        if (!NT_SUCCESS(status)) {
            if (stage >= 4) FlushFailure(Io, status, stage, &scsi, sizeof(scsi), returned);
            else FlushFailure(Io, status, stage, stage > 1 ? &command : NULL, sizeof(command), returned);
        }
        ExReleaseResourceLite(&Io->Resource);
        KeLeaveCriticalRegion();
    }
    return status;
}

static NTSTATUS IdentifyBarrierTarget(PEXT2_VCB Vcb, EXT4_ATOMIC_IO *Io,
    const PARTITION_INFORMATION_EX *Partition)
{
    STORAGE_PROPERTY_QUERY query = {0};
    UCHAR buffer[512] = {0};
    STORAGE_DEVICE_DESCRIPTOR *descriptor = (STORAGE_DEVICE_DESCRIPTOR *)buffer;
    ULONG bytes = sizeof(buffer);
    NTSTATUS status;
    query.PropertyId = StorageDeviceProperty;
    query.QueryType = PropertyStandardQuery;
    status = Ext2DiskIoControl(Io->Device, IOCTL_STORAGE_QUERY_PROPERTY,
        &query, sizeof(query), buffer, &bytes);
    if (!NT_SUCCESS(status)) return status;
    if (bytes >= sizeof(*descriptor)) Io->BusType = descriptor->BusType;
    /* A Windows physical-size report alone does not establish NVMe namespace
     * power-fail atomicity. Only checksum-free ext4 is qualified on this route
     * until namespace atomic-write size and boundary limits are attested. */
    if (Io->BusType == BusTypeNvme &&
        (Vcb->DiskGeometry.BytesPerSector != 512 ||
         (Vcb->SuperBlock->s_feature_ro_compat & EXT4_FEATURE_RO_COMPAT_METADATA_CSUM)))
        return STATUS_NOT_SUPPORTED;
    if (bytes < sizeof(*descriptor) || descriptor->Size < sizeof(*descriptor) ||
        descriptor->Version < sizeof(*descriptor) || descriptor->DeviceType != 0 ||
        descriptor->RemovableMedia ||
        (descriptor->BusType != BusTypeAta && descriptor->BusType != BusTypeSata &&
         descriptor->BusType != BusTypeUsb && descriptor->BusType != BusTypeScsi &&
         descriptor->BusType != BusTypeSas && descriptor->BusType != BusTypeNvme))
        return STATUS_NOT_SUPPORTED;
    bytes = sizeof(Io->Number);
    status = Ext2DiskIoControl(Io->Device, IOCTL_STORAGE_GET_DEVICE_NUMBER,
        NULL, 0, &Io->Number, &bytes);
    if (!NT_SUCCESS(status)) return status;
    if (bytes != sizeof(Io->Number) || Io->Number.DeviceType != FILE_DEVICE_DISK ||
        Io->Number.DeviceNumber == MAXULONG || !Partition->PartitionNumber ||
        Io->Number.PartitionNumber != Partition->PartitionNumber ||
        Io->Number.DeviceNumber != Vcb->StorageNumber.DeviceNumber ||
        (Partition->PartitionStyle != PARTITION_STYLE_MBR && Partition->PartitionStyle != PARTITION_STYLE_GPT))
        return STATUS_DEVICE_CONFIGURATION_ERROR;
    return STATUS_SUCCESS;
}

static NTSTATUS GeometryFailure(PEXT2_VCB Vcb, NTSTATUS Status, ULONG Step,
    const FILE_FS_SECTOR_SIZE_INFORMATION *Sector, const STORAGE_ACCESS_ALIGNMENT_DESCRIPTOR *Alignment,
    const PARTITION_INFORMATION_EX *Partition, ULONG Reason)
{
    struct {
        FILE_FS_SECTOR_SIZE_INFORMATION Sector;
        STORAGE_ACCESS_ALIGNMENT_DESCRIPTOR Alignment;
        LONGLONG QueriedOffset, QueriedBytes, CachedOffset, CachedBytes;
    } detail;
    PIO_ERROR_LOG_PACKET packet;
    ULONG packetBytes = FIELD_OFFSET(IO_ERROR_LOG_PACKET, DumpData) + sizeof(detail);
    C_ASSERT(FIELD_OFFSET(IO_ERROR_LOG_PACKET, DumpData) + sizeof(detail) <= 255);
    Ext4RecordWriteDiagnosticEx(Vcb, EXT4_DIAG_ATOMIC_GEOMETRY, Status,
        Partition->StartingOffset.QuadPart, Sector->PhysicalBytesPerSectorForAtomicity,
        Vcb->TargetDeviceObject->AlignmentRequirement, Reason);
    detail.Sector = *Sector;
    detail.Alignment = *Alignment;
    detail.QueriedOffset = Partition->StartingOffset.QuadPart;
    detail.QueriedBytes = Partition->PartitionLength.QuadPart;
    detail.CachedOffset = Vcb->PartitionInformation.StartingOffset.QuadPart;
    detail.CachedBytes = Vcb->PartitionInformation.PartitionLength.QuadPart;
    packet = IoAllocateErrorLogEntry(Ext2Global->DiskdevObject, (UCHAR)packetBytes);
    if (packet) {
        RtlZeroMemory(packet, packetBytes);
        packet->ErrorCode = IO_ERR_DRIVER_ERROR;
        packet->FinalStatus = Status;
        packet->UniqueErrorValue = 0xa4000000u | Step;
        packet->DumpDataSize = sizeof(detail);
        RtlCopyMemory(packet->DumpData, &detail, sizeof(detail));
        IoWriteErrorLogEntry(packet);
    }
    return Status;
}


static NTSTATUS Transfer(EXT4_ATOMIC_IO *Io, ULONGLONG Offset, UCHAR Operation)
{
    KEVENT event;
    IO_STATUS_BLOCK iosb = {0};
    LARGE_INTEGER position;
    PIRP irp;
    NTSTATUS status;
    if (Offset > Io->PartitionBytes || Io->Physical > Io->PartitionBytes - Offset)
        return STATUS_INVALID_PARAMETER;
    position.QuadPart = Offset;
    KeInitializeEvent(&event, NotificationEvent, FALSE);
    irp = IoBuildSynchronousFsdRequest(Operation, Io->Device, Io->Buffer, Io->Physical,
        &position, &event, &iosb);
    if (!irp) return STATUS_INSUFFICIENT_RESOURCES;
    status = IoCallDriver(Io->Device, irp);
    if (status == STATUS_PENDING) {
        KeWaitForSingleObject(&event, Executive, KernelMode, FALSE, NULL);
        status = iosb.Status;
    }
    if (NT_SUCCESS(status) && iosb.Information != Io->Physical) return STATUS_DEVICE_DATA_ERROR;
    return status;
}

NTSTATUS Ext4PrepareAtomicWrites(PEXT2_VCB Vcb)
{
    FILE_FS_SECTOR_SIZE_INFORMATION sector = {0};
    STORAGE_PROPERTY_QUERY query = {0};
    STORAGE_ACCESS_ALIGNMENT_DESCRIPTOR alignment = {0};
    PARTITION_INFORMATION_EX partition = {0};
    ULONG bytes;
    ULONG reason = EXT4_DIAG_REASON_NONE;
    EXT4_ATOMIC_IO *io;
    NTSTATUS status;
    BOOLEAN legacy512 = FALSE, labSuper = FALSE;
    if (!Vcb || !Vcb->TargetDeviceObject || !Vcb->SuperBlock) return STATUS_INVALID_PARAMETER;
#ifdef EXT4_LAB_512N_SUPER
    /* A research binary cannot write unrelated volumes even through an
     * otherwise production-supported 4KiB path if accidentally installed. */
    if (!Ext4LabSuperMatches(Vcb->SuperBlock))
        return STATUS_NOT_SUPPORTED;
#endif
    if (Vcb->AtomicIo) return STATUS_SUCCESS;
    status = FsRtlGetSectorSizeInformation(Vcb->TargetDeviceObject, &sector);
    if (!NT_SUCCESS(status))
        return GeometryFailure(Vcb, STATUS_NOT_SUPPORTED, 1, &sector, &alignment, &partition, EXT4_DIAG_REASON_NONE);
    query.PropertyId = StorageAccessAlignmentProperty;
    query.QueryType = PropertyStandardQuery;
    bytes = sizeof(alignment);
    status = Ext2DiskIoControl(Vcb->TargetDeviceObject, IOCTL_STORAGE_QUERY_PROPERTY,
        &query, sizeof(query), &alignment, &bytes);
    if (!NT_SUCCESS(status) || bytes < sizeof(alignment) || alignment.Size < sizeof(alignment)) {
        /* USBSTOR can expose only the documented FsRtl logical-sector fallback:
         * 512-byte logical/atomic sectors, aligned flags, unknown physical
         * offsets, and no StorageAccessAlignmentProperty implementation.
         * This cannot support a checksummed 1KiB superblock. A checksum-free
         * volume may use the ordinary logical-sector guarantee, with ownership
         * checked against the authoritative partition below. Never promote
         * this report to a larger physical atomicity or bypass malformed data. */
        if ((status == STATUS_INVALID_DEVICE_REQUEST || status == STATUS_NOT_SUPPORTED ||
             status == STATUS_NOT_IMPLEMENTED) &&
            !(Vcb->SuperBlock->s_feature_ro_compat & EXT4_FEATURE_RO_COMPAT_METADATA_CSUM) &&
            sector.LogicalBytesPerSector == 512 && sector.PhysicalBytesPerSectorForAtomicity == 512 &&
            Vcb->DiskGeometry.BytesPerSector == 512 &&
            (sector.Flags & (SSINFO_FLAGS_ALIGNED_DEVICE | SSINFO_FLAGS_PARTITION_ALIGNED_ON_DEVICE)) ==
                (SSINFO_FLAGS_ALIGNED_DEVICE | SSINFO_FLAGS_PARTITION_ALIGNED_ON_DEVICE) &&
            (sector.ByteOffsetForSectorAlignment == 0 || sector.ByteOffsetForSectorAlignment == MAXULONG) &&
            (sector.ByteOffsetForPartitionAlignment == 0 || sector.ByteOffsetForPartitionAlignment == MAXULONG))
            legacy512 = TRUE;
        else return GeometryFailure(Vcb, STATUS_NOT_SUPPORTED, 2, &sector, &alignment, &partition, EXT4_DIAG_REASON_NONE);
    }
    bytes = sizeof(partition);
    status = Ext2DiskIoControl(Vcb->TargetDeviceObject, IOCTL_DISK_GET_PARTITION_INFO_EX,
        NULL, 0, &partition, &bytes);
    if (!NT_SUCCESS(status) || bytes < sizeof(partition) || partition.StartingOffset.QuadPart < 0 ||
        partition.PartitionLength.QuadPart <= 0)
        return GeometryFailure(Vcb, STATUS_NOT_SUPPORTED, 3, &sector, &alignment, &partition, EXT4_DIAG_REASON_NONE);
    if ((!legacy512 && (!alignment.BytesPerPhysicalSector || sector.LogicalBytesPerSector != alignment.BytesPerLogicalSector ||
        sector.PhysicalBytesPerSectorForAtomicity != alignment.BytesPerPhysicalSector ||
        sector.ByteOffsetForSectorAlignment != alignment.BytesOffsetForSectorAlignment ||
        sector.ByteOffsetForPartitionAlignment == MAXULONG ||
        sector.ByteOffsetForPartitionAlignment != (ULONGLONG)partition.StartingOffset.QuadPart % alignment.BytesPerPhysicalSector)) ||
        sector.LogicalBytesPerSector != Vcb->DiskGeometry.BytesPerSector ||
        partition.PartitionLength.QuadPart != Vcb->PartitionInformation.PartitionLength.QuadPart)
        return GeometryFailure(Vcb, STATUS_DEVICE_CONFIGURATION_ERROR, 4, &sector, &alignment, &partition, EXT4_DIAG_REASON_NONE);
    /* Compile flag alone is insufficient: this exception belongs only to one
     * generated, labeled lab volume with a valid current primary. A dirty
     * start also requires no-write journal preflight before replay. */
    if (sector.LogicalBytesPerSector == 512 && sector.PhysicalBytesPerSectorForAtomicity == 512 &&
        Ext4LabSuperMatches(Vcb->SuperBlock) && ext4_superblock_csum_verify(Vcb->SuperBlock) &&
        (Vcb->SuperBlock->s_state & EXT4_VALID_FS) && !(Vcb->SuperBlock->s_state & EXT4_ERROR_FS) &&
        Vcb->BlockSize == 4096 &&
        !Vcb->SuperBlock->s_last_orphan)
        labSuper = TRUE;
    status = Ext4CheckAtomicGeometryEx(sector.LogicalBytesPerSector, sector.PhysicalBytesPerSectorForAtomicity,
        legacy512 ? 0 : sector.ByteOffsetForSectorAlignment, partition.StartingOffset.QuadPart,
        partition.PartitionLength.QuadPart, Vcb->BlockSize,
        !labSuper && !!(Vcb->SuperBlock->s_feature_ro_compat & EXT4_FEATURE_RO_COMPAT_METADATA_CSUM), &reason);
    if (!NT_SUCCESS(status)) return GeometryFailure(Vcb, status, 5, &sector, &alignment, &partition, reason);
    /* The older partition query can supply only length on GPT. Its synthetic
     * zero offset cannot contradict the fresh, verified extended query. */
    Vcb->PartitionInformation.StartingOffset = partition.StartingOffset;
    io = Ext2AllocatePool(NonPagedPool, sizeof(*io), EXT4_ATOMIC_IO_TAG);
    if (!io) return STATUS_INSUFFICIENT_RESOURCES;
    RtlZeroMemory(io, sizeof(*io));
    io->Physical = sector.PhysicalBytesPerSectorForAtomicity;
    io->Logical = sector.LogicalBytesPerSector;
    io->LabSuper = labSuper;
#ifdef EXT4_LAB_512N_SUPER
    if (labSuper) RtlCopyMemory(&io->LabSuperBase, Vcb->SuperBlock, sizeof(io->LabSuperBase));
#endif
    io->Allocation = Ext2AllocatePool(NonPagedPool, (SIZE_T)io->Physical * 2, EXT4_ATOMIC_IO_TAG);
    if (!io->Allocation) { Ext2FreePool(io, EXT4_ATOMIC_IO_TAG); return STATUS_INSUFFICIENT_RESOURCES; }
    io->Buffer = (UCHAR *)(((ULONG_PTR)io->Allocation + io->Physical - 1) & ~((ULONG_PTR)io->Physical - 1));
    status = ExInitializeResourceLite(&io->Resource);
    if (!NT_SUCCESS(status)) {
        Ext2FreePool(io->Allocation, EXT4_ATOMIC_IO_TAG);
        Ext2FreePool(io, EXT4_ATOMIC_IO_TAG);
        return status;
    }
    io->Device = Vcb->TargetDeviceObject;
    ObReferenceObject(io->Device);
    io->PartitionBytes = partition.PartitionLength.QuadPart;
    io->References = 1;
    status = IdentifyBarrierTarget(Vcb, io, &partition);
    if (NT_SUCCESS(status) && legacy512 && io->BusType != BusTypeUsb &&
        io->BusType != BusTypeScsi && io->BusType != BusTypeSas) status = STATUS_NOT_SUPPORTED;
    if (NT_SUCCESS(status)) status = Ext4AtomicFlush(io);
    else FlushFailure(io, status, 0, NULL, 0, 0);
    if (!NT_SUCCESS(status)) {
        Ext4DereferenceAtomicIo(io);
        return status;
    }
    Vcb->AtomicIo = io;
    return STATUS_SUCCESS;
}

EXT4_ATOMIC_IO *Ext4ReferenceAtomicIo(PEXT2_VCB Vcb)
{
    EXT4_ATOMIC_IO *io = Vcb->AtomicIo;
    if (io) InterlockedIncrement(&io->References);
    return io;
}

VOID Ext4DereferenceAtomicIo(EXT4_ATOMIC_IO *Io)
{
    if (!Io || InterlockedDecrement(&Io->References)) return;
    ExDeleteResourceLite(&Io->Resource);
    ObDereferenceObject(Io->Device);
    Ext2FreePool(Io->Allocation, EXT4_ATOMIC_IO_TAG);
    Ext2FreePool(Io, EXT4_ATOMIC_IO_TAG);
}

VOID Ext4DestroyAtomicWrites(PEXT2_VCB Vcb)
{
    EXT4_ATOMIC_IO *io = Vcb->AtomicIo;
    Vcb->AtomicIo = NULL;
    Ext4DereferenceAtomicIo(io);
}

NTSTATUS Ext4AtomicWrite(EXT4_ATOMIC_IO *Io, ULONG BlockBytes, ULONGLONG Block, const UCHAR *Image)
{
    ULONGLONG offset;
    ULONG left = BlockBytes;
    NTSTATUS status = STATUS_SUCCESS;
    if (!Io) return STATUS_NOT_SUPPORTED;
    if (!Image || !BlockBytes || BlockBytes % Io->Logical ||
        Block >= Io->PartitionBytes / BlockBytes) return STATUS_INVALID_PARAMETER;
    offset = Block * BlockBytes;
    KeEnterCriticalRegion();
    ExAcquireResourceExclusiveLite(&Io->Resource, TRUE);
    __try {
#ifdef EXT4_LAB_512N_SUPER
        if (Io->LabSuper && Block == SUPER_BLOCK_OFFSET / BlockBytes) {
            EXT2_SUPER_BLOCK encoded, current;
            ULONG part, primary = SUPER_BLOCK_OFFSET % BlockBytes;
            if (Io->Physical != 512 || BlockBytes < 1024 || BlockBytes > 4096 ||
                primary > BlockBytes - sizeof(encoded)) {
                status = STATUS_NOT_SUPPORTED; __leave;
            }
            RtlCopyMemory(&encoded, Image + primary, sizeof(encoded));
            status = Ext4LabEncodeSuperTransition(&Io->LabSuperBase, &encoded);
            if (!NT_SUCCESS(status)) __leave;
            if (RtlCompareMemory(&encoded, Image + primary, sizeof(encoded)) != sizeof(encoded)) {
                status = STATUS_NOT_SUPPORTED; __leave;
            }
            RtlCopyMemory(&current, &Io->LabSuperBase, sizeof(current));
            /* Validate every untouched sector before issuing any write. The
             * private input image must not hide boot-area or padding changes. */
            for (part = 0; part < BlockBytes; part += 512) {
                status = Transfer(Io, offset + part, IRP_MJ_READ);
                if (!NT_SUCCESS(status)) __leave;
                if (part == primary)
                    RtlCopyMemory(&current, Io->Buffer, 512);
                else if (RtlCompareMemory(Io->Buffer, Image + part, 512) != 512) {
                    status = STATUS_VERIFY_REQUIRED; __leave;
                }
            }
            status = Ext4LabEncodeSuperTransition(&Io->LabSuperBase, &current);
            if (!NT_SUCCESS(status)) __leave;
            RtlCopyMemory(Io->Buffer, Image + primary, 512);
            status = Transfer(Io, offset + primary, IRP_MJ_WRITE);
            __leave;
        }
#endif
        while (left) {
            ULONG delta = (ULONG)(offset % Io->Physical);
            ULONG count = min(left, Io->Physical - delta);
            ULONGLONG home = offset - delta;
            if (delta || count != Io->Physical) {
                status = Transfer(Io, home, IRP_MJ_READ);
                if (!NT_SUCCESS(status)) __leave;
            }
            RtlCopyMemory(Io->Buffer + delta, Image, count);
            status = Transfer(Io, home, IRP_MJ_WRITE);
            if (!NT_SUCCESS(status)) __leave;
            offset += count; Image += count; left -= count;
        }
    } __finally {
        ExReleaseResourceLite(&Io->Resource);
        KeLeaveCriticalRegion();
    }
    return status;
}
