/* SPDX-License-Identifier: GPL-2.0-only */
#pragma once
#include "ext4tx.h"

typedef struct _EXT4_VOLUME_TX EXT4_VOLUME_TX;

/* Mount setup calls Start after the filesystem geometry and journal inode can
 * be read. All file mutations and cache drains must be quiesced before Finish
 * or Destroy. The session serializes journal commits and raw block reads. */
NTSTATUS Ext4StartVolumeTx(PEXT2_VCB Vcb, EXT4_VOLUME_TX **Session);
NTSTATUS Ext4ReadVolumeBlock(EXT4_VOLUME_TX *Session, ULONGLONG Home, UCHAR *Image);
BOOLEAN Ext4VolumeHomeBlock(EXT4_VOLUME_TX *Session, ULONGLONG Home);
BOOLEAN Ext4VolumeDataBlock(EXT4_VOLUME_TX *Session, ULONGLONG Home);
NTSTATUS Ext4VolumeCommit(EXT4_VOLUME_TX *Session,
    const EXT4_TX_BLOCK *Data, ULONG DataCount,
    const EXT4_TX_BLOCK *Metadata, ULONG MetadataCount);
NTSTATUS Ext4FinishVolumeTx(EXT4_VOLUME_TX *Session);
NTSTATUS Ext4FlushVolumeTx(EXT4_VOLUME_TX *Session);
VOID Ext4DestroyVolumeTx(EXT4_VOLUME_TX *Session);
/* NULL outside the explicitly bound research session. The caller retains the
 * session (normally by holding VCB MainResource) while using this pointer. */
const EXT2_SUPER_BLOCK *Ext4VolumeLabSuperBase(EXT4_VOLUME_TX *Session);
/* A writable mapped stream retains the session until its section state can no
 * longer issue paging writes. Retention and admission require an existing
 * owner or stream reference. Finish refuses retained mapped streams. */
BOOLEAN Ext4ReferenceVolumeTx(EXT4_VOLUME_TX *Session);
VOID Ext4DereferenceVolumeTx(EXT4_VOLUME_TX *Session);
NTSTATUS Ext4WriteMappedBlocks(EXT4_VOLUME_TX *Session, const EXT4_TX_BLOCK *Data, ULONG Count);

/* These synchronous raw transfers bypass the volume metadata cache. Callers
 * own cache coherence and must wait for completion before releasing Image. */
NTSTATUS Ext4RawVolumeRead(PEXT2_VCB Vcb, ULONGLONG Block, UCHAR *Image);
NTSTATUS Ext4RawVolumeWrite(PEXT2_VCB Vcb, ULONGLONG Block, const UCHAR *Image);
