/* SPDX-License-Identifier: GPL-2.0-only */
#pragma once

typedef struct _EXT4_ATOMIC_IO EXT4_ATOMIC_IO;

NTSTATUS Ext4CheckAtomicGeometry(ULONG Logical, ULONG Physical, ULONG DeviceOffset,
    ULONGLONG PartitionOffset, ULONGLONG PartitionBytes, ULONG BlockBytes, BOOLEAN Checksummed);
NTSTATUS Ext4CheckAtomicGeometryEx(ULONG Logical, ULONG Physical, ULONG DeviceOffset,
    ULONGLONG PartitionOffset, ULONGLONG PartitionBytes, ULONG BlockBytes, BOOLEAN Checksummed, PULONG Reason);
NTSTATUS Ext4PrepareAtomicWrites(PEXT2_VCB Vcb);
VOID Ext4DestroyAtomicWrites(PEXT2_VCB Vcb);
EXT4_ATOMIC_IO *Ext4ReferenceAtomicIo(PEXT2_VCB Vcb);
VOID Ext4DereferenceAtomicIo(EXT4_ATOMIC_IO *Io);
NTSTATUS Ext4AtomicWrite(EXT4_ATOMIC_IO *Io, ULONG BlockBytes, ULONGLONG Block, const UCHAR *Image);
NTSTATUS Ext4AtomicFlush(EXT4_ATOMIC_IO *Io);
BOOLEAN Ext4AtomicLabSuper(EXT4_ATOMIC_IO *Io);
NTSTATUS Ext4CheckAtaFlushResult(UCHAR Status, ULONG TransferBytes);
NTSTATUS Ext4CheckScsiFlushResult(const VOID *Packet, ULONG Returned, ULONG Capacity);
