/* SPDX-License-Identifier: GPL-2.0-only */
#pragma once
NTSTATUS Ext4SetWriteRequest(PFILE_OBJECT Owner, const EXT4_WRITE_REQUEST *Request);
NTSTATUS Ext4GetWriteDiagnostic(PFILE_OBJECT Owner, EXT4_WRITE_DIAGNOSTIC *Diagnostic);
VOID Ext4RecordWriteDiagnostic(PEXT2_VCB Vcb, ULONG Phase, NTSTATUS Status,
    ULONGLONG ByteOffset, ULONG Length, ULONG AlignmentMask);
VOID Ext4RecordWriteDiagnosticEx(PEXT2_VCB Vcb, ULONG Phase, NTSTATUS Status,
    ULONGLONG ByteOffset, ULONG Length, ULONG AlignmentMask, ULONG Reason);
VOID Ext4ClearWriteRequest(PFILE_OBJECT Owner);
BOOLEAN Ext4HasWriteRequest(PDEVICE_OBJECT Target, const UCHAR *Uuid);
NTSTATUS Ext4BeginVolumeWrites(PEXT2_VCB Vcb, PFILE_OBJECT Owner, const EXT4_WRITE_REQUEST *Request);
NTSTATUS Ext4EndVolumeWrites(PEXT2_VCB Vcb);
NTSTATUS Ext4FlushVolumeWrites(PEXT2_VCB Vcb);
NTSTATUS Ext4FlushFileWrites(PEXT2_FCB Fcb, BOOLEAN DetachMappedStream);
NTSTATUS Ext4ReapMappedStreams(PEXT2_VCB Vcb);
