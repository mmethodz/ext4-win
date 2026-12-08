/* SPDX-License-Identifier: GPL-2.0-only */
#include "ext2fs.h"
#include "ext4volume_tx.h"
#include "ext4orphancheck.h"
#include "ext4atomic_io.h"
#include "ext4inode_cache.h"
#ifdef EXT4_LAB_512N_SUPER
#include "ext4lab_super.h"
#endif

#define EXT4_VOLUME_TX_TAG 'vT4E'

typedef struct {
    ULONGLONG First, End;
} EXT4_RESERVED_RANGE;

struct _EXT4_VOLUME_TX {
    PEXT2_VCB Vcb;
    ERESOURCE Resource;
    EXT4_TX_IO Io;
    ULONG *JournalMap;
    ULONG *JournalSorted;
    UCHAR *JournalSuper;
    UCHAR *Scratch;
    UCHAR *SuperBlock;
    EXT4_RESERVED_RANGE *Reserved;
    ULONG ReservedCount;
    ULONG ReservedCapacity;
    ULONG TreeBlocks;
    PDEVICE_OBJECT Device;
    ULONGLONG PartitionBytes;
    volatile LONG References;
    BOOLEAN Removing;
    BOOLEAN MappedWritesAllowed;
    EXT4_ATOMIC_IO *AtomicIo;
#ifdef EXT4_LAB_512N_SUPER
    EXT2_SUPER_BLOCK LabSuperBaseline;
#endif
};

const EXT2_SUPER_BLOCK *Ext4VolumeLabSuperBase(EXT4_VOLUME_TX *Session)
{
#ifdef EXT4_LAB_512N_SUPER
    return Session ? Session->Io.LabSuperBase : NULL;
#else
    UNREFERENCED_PARAMETER(Session);
    return NULL;
#endif
}

static NTSTATUS DeviceTransfer(PDEVICE_OBJECT Device, ULONG Bytes, ULONGLONG PartitionBytes,
    ULONGLONG Block, UCHAR *Image, UCHAR Operation)
{
    KEVENT event;
    IO_STATUS_BLOCK iosb = {0};
    LARGE_INTEGER offset;
    PIRP irp;
    NTSTATUS status;
    if (!Device || !Image || (Bytes != 1024 && Bytes != 2048 && Bytes != 4096))
        return STATUS_INVALID_PARAMETER;
    if (!PartitionBytes || Block >= PartitionBytes / Bytes)
        return STATUS_INVALID_PARAMETER;
    offset.QuadPart = Block * Bytes;
    KeInitializeEvent(&event, NotificationEvent, FALSE);
    irp = IoBuildSynchronousFsdRequest(Operation, Device, Image, Bytes, &offset, &event, &iosb);
    if (!irp) return STATUS_INSUFFICIENT_RESOURCES;
    status = IoCallDriver(Device, irp);
    if (status == STATUS_PENDING) {
        KeWaitForSingleObject(&event, Executive, KernelMode, FALSE, NULL);
        status = iosb.Status;
    }
    if (NT_SUCCESS(status) && iosb.Information != Bytes) return STATUS_DEVICE_DATA_ERROR;
    return status;
}

NTSTATUS Ext4RawVolumeRead(PEXT2_VCB Vcb, ULONGLONG Block, UCHAR *Image)
{
    if (!Vcb || Vcb->PartitionInformation.PartitionLength.QuadPart <= 0) return STATUS_INVALID_PARAMETER;
    return DeviceTransfer(Vcb->TargetDeviceObject, Vcb->BlockSize,
        Vcb->PartitionInformation.PartitionLength.QuadPart, Block, Image, IRP_MJ_READ);
}

NTSTATUS Ext4RawVolumeWrite(PEXT2_VCB Vcb, ULONGLONG Block, const UCHAR *Image)
{
    if (!Vcb || Vcb->PartitionInformation.PartitionLength.QuadPart <= 0) return STATUS_INVALID_PARAMETER;
    return Ext4AtomicWrite(Vcb->AtomicIo, Vcb->BlockSize, Block, Image);
}

static BOOLEAN HomeBlock(PVOID Context, ULONGLONG Block)
{
    EXT4_VOLUME_TX *session = Context;
    ULONG low = 0, high = session->Io.JournalBlocks;
    if (Block >= session->Io.FsBlocks) return FALSE;
    while (low < high) {
        ULONG middle = low + (high - low) / 2;
        ULONG current = session->JournalSorted[middle];
        if (current == Block) return FALSE;
        if (current < Block) low = middle + 1;
        else high = middle;
    }
    return TRUE;
}

BOOLEAN Ext4VolumeHomeBlock(EXT4_VOLUME_TX *Session, ULONGLONG Home)
{
    return Session && HomeBlock(Session, Home);
}

static BOOLEAN StructuralMetadata(EXT4_VOLUME_TX *Session, ULONGLONG Block)
{
    ULONG low = 0, high = Session->ReservedCount;
    while (low < high) {
        ULONG middle = low + (high - low) / 2;
        EXT4_RESERVED_RANGE *range = Session->Reserved + middle;
        if (Block < range->First) high = middle;
        else if (Block >= range->End) low = middle + 1;
        else return TRUE;
    }
    return FALSE;
}

static VOID SiftRanges(EXT4_RESERVED_RANGE *Ranges, ULONG Root, ULONG Count)
{
    for (;;) {
        ULONG child = Root * 2 + 1;
        EXT4_RESERVED_RANGE temporary;
        if (child >= Count) return;
        if (child + 1 < Count && Ranges[child].First < Ranges[child + 1].First) ++child;
        if (Ranges[Root].First >= Ranges[child].First) return;
        temporary = Ranges[Root]; Ranges[Root] = Ranges[child]; Ranges[child] = temporary;
        Root = child;
    }
}

static VOID MergeReserved(EXT4_VOLUME_TX *Session)
{
    EXT4_RESERVED_RANGE *ranges = Session->Reserved;
    ULONG i, count = Session->ReservedCount, used = 1;
    EXT4_RESERVED_RANGE temporary;
    for (i = count / 2; i > 0; --i) SiftRanges(ranges, i - 1, count);
    for (i = count - 1; i > 0; --i) {
        temporary = ranges[0]; ranges[0] = ranges[i]; ranges[i] = temporary;
        SiftRanges(ranges, 0, i);
    }
    for (i = 1; i < count; ++i) {
        if (ranges[i].First <= ranges[used - 1].End) {
            if (ranges[i].End > ranges[used - 1].End) ranges[used - 1].End = ranges[i].End;
        } else ranges[used++] = ranges[i];
    }
    Session->ReservedCount = used;
}

BOOLEAN Ext4VolumeDataBlock(EXT4_VOLUME_TX *Session, ULONGLONG Home)
{
    return Session && HomeBlock(Session, Home) && !StructuralMetadata(Session, Home);
}

static NTSTATUS ReserveRange(EXT4_VOLUME_TX *Session, ULONGLONG First, ULONGLONG Length)
{
    EXT4_RESERVED_RANGE *range;
    if (!Length || First >= Session->Io.FsBlocks || Length > Session->Io.FsBlocks - First)
        return STATUS_DISK_CORRUPT_ERROR;
    if (Session->ReservedCount == Session->ReservedCapacity) {
        ULONG capacity;
        EXT4_RESERVED_RANGE *grown;
        if (Session->ReservedCapacity > MAXULONG / (2 * sizeof(*grown))) return STATUS_INSUFFICIENT_RESOURCES;
        capacity = Session->ReservedCapacity * 2;
        grown = Ext2AllocatePool(NonPagedPool, (SIZE_T)capacity * sizeof(*grown), EXT4_VOLUME_TX_TAG);
        if (!grown) return STATUS_INSUFFICIENT_RESOURCES;
        RtlCopyMemory(grown, Session->Reserved, Session->ReservedCount * sizeof(*grown));
        Ext2FreePool(Session->Reserved, EXT4_VOLUME_TX_TAG);
        Session->Reserved = grown;
        Session->ReservedCapacity = capacity;
    }
    range = Session->Reserved + Session->ReservedCount++;
    range->First = First;
    range->End = First + Length;
    return STATUS_SUCCESS;
}

static NTSTATUS ReserveMetadata(EXT4_VOLUME_TX *Session)
{
    PEXT2_VCB Vcb = Session->Vcb;
    ULONG groups = Vcb->sbi.s_groups_count, group;
    NTSTATUS status;
    if (!groups || groups > (MAXULONG / sizeof(EXT4_RESERVED_RANGE) - 1) / 4)
        return STATUS_DISK_CORRUPT_ERROR;
    Session->Reserved = Ext2AllocatePool(NonPagedPool,
        ((SIZE_T)groups * 4 + 1) * sizeof(EXT4_RESERVED_RANGE), EXT4_VOLUME_TX_TAG);
    if (!Session->Reserved) return STATUS_INSUFFICIENT_RESOURCES;
    Session->ReservedCapacity = groups * 4 + 1;
    status = ReserveRange(Session, 0, Vcb->SuperBlock->s_first_data_block + 1);
    if (!NT_SUCCESS(status)) return status;
    for (group = 0; group < groups; ++group) {
        struct ext4_group_desc *desc = ext4_get_group_desc(&Vcb->sb, group, NULL);
        ULONGLONG first = (ULONGLONG)group * Vcb->SuperBlock->s_blocks_per_group + Vcb->SuperBlock->s_first_data_block;
        if (!desc) return STATUS_DISK_CORRUPT_ERROR;
        if (ext3_bg_has_super(&Vcb->sb, group)) {
            ULONGLONG count = 1 + (ULONGLONG)ext4_bg_num_gdb(&Vcb->sb, group) + Vcb->SuperBlock->s_reserved_gdt_blocks;
            status = ReserveRange(Session, first, count);
            if (!NT_SUCCESS(status)) return status;
        }
        status = ReserveRange(Session, ext4_block_bitmap(&Vcb->sb, desc), 1);
        if (!NT_SUCCESS(status)) return status;
        status = ReserveRange(Session, ext4_inode_bitmap(&Vcb->sb, desc), 1);
        if (!NT_SUCCESS(status)) return status;
        status = ReserveRange(Session, ext4_inode_table(&Vcb->sb, desc), Vcb->sbi.s_itb_per_group);
        if (!NT_SUCCESS(status)) return status;
    }
    MergeReserved(Session);
    return STATUS_SUCCESS;
}

static NTSTATUS ProtectTreeBlock(EXT4_VOLUME_TX *Session, ULONGLONG Block)
{
    if (!Block || !HomeBlock(Session, Block)) return STATUS_DISK_CORRUPT_ERROR;
    /* A corrupt tree must not cause unbounded traversal or pool consumption. */
    if (++Session->TreeBlocks > 65536) return STATUS_NOT_SUPPORTED;
    return ReserveRange(Session, Block, 1);
}

static NTSTATUS ProtectExtentTree(EXT4_VOLUME_TX *Session, struct inode *Inode,
    struct ext4_extent_header *Header, ULONG Bytes, ULONG ExpectedDepth)
{
    ULONG i, maximum;
    if (Header->eh_magic != EXT4_EXT_MAGIC || Header->eh_depth != ExpectedDepth || ExpectedDepth > 5 ||
        Bytes < sizeof(*Header)) return STATUS_DISK_CORRUPT_ERROR;
    maximum = (Bytes - sizeof(*Header)) / sizeof(struct ext4_extent_idx);
    if (!Header->eh_max || Header->eh_max > maximum || Header->eh_entries > Header->eh_max)
        return STATUS_DISK_CORRUPT_ERROR;
    if (!ExpectedDepth) return STATUS_SUCCESS;
    for (i = 0; i < Header->eh_entries; ++i) {
        struct ext4_extent_idx *index = (struct ext4_extent_idx *)(Header + 1) + i;
        ULONGLONG block = ((ULONGLONG)index->ei_leaf_hi << 32) | index->ei_leaf_lo;
        UCHAR *image;
        NTSTATUS status = ProtectTreeBlock(Session, block);
        if (!NT_SUCCESS(status)) return status;
        image = Ext2AllocatePool(NonPagedPool, Session->Io.BlockBytes, EXT4_VOLUME_TX_TAG);
        if (!image) return STATUS_INSUFFICIENT_RESOURCES;
        status = Ext4RawVolumeRead(Session->Vcb, block, image);
        if (NT_SUCCESS(status)) {
            struct ext4_extent_header *child = (struct ext4_extent_header *)image;
            if (child->eh_max > (Session->Io.BlockBytes - sizeof(*child) - sizeof(struct ext4_extent_tail)) / sizeof(struct ext4_extent))
                status = STATUS_DISK_CORRUPT_ERROR;
            else if (!ext4_extent_block_csum_verify(Inode, child)) status = STATUS_DISK_CORRUPT_ERROR;
            else status = ProtectExtentTree(Session, Inode, child, Session->Io.BlockBytes, ExpectedDepth - 1);
        }
        Ext2FreePool(image, EXT4_VOLUME_TX_TAG);
        if (!NT_SUCCESS(status)) return status;
    }
    return STATUS_SUCCESS;
}

static NTSTATUS ProtectIndirectTree(EXT4_VOLUME_TX *Session, ULONGLONG Block, ULONG Depth, BOOLEAN OwnData)
{
    ULONG *image, i;
    NTSTATUS status;
    if (!Block) return STATUS_SUCCESS;
    status = ProtectTreeBlock(Session, Block);
    if (!NT_SUCCESS(status)) return status;
    if (!Depth) return STATUS_SUCCESS;
    image = Ext2AllocatePool(NonPagedPool, Session->Io.BlockBytes, EXT4_VOLUME_TX_TAG);
    if (!image) return STATUS_INSUFFICIENT_RESOURCES;
    status = Ext4RawVolumeRead(Session->Vcb, Block, (UCHAR *)image);
    if (NT_SUCCESS(status)) {
        for (i = 0; i < Session->Io.BlockBytes / sizeof(*image); ++i) {
            if (!image[i] || (Depth == 1 && !OwnData)) continue;
            status = ProtectIndirectTree(Session, image[i], Depth - 1, OwnData);
            if (!NT_SUCCESS(status)) break;
        }
    }
    Ext2FreePool(image, EXT4_VOLUME_TX_TAG);
    return status;
}

static NTSTATUS ProtectInodeTree(EXT4_VOLUME_TX *Session, struct inode *Inode, BOOLEAN OwnData)
{
    ULONG i;
    NTSTATUS status;
    if (INODE_HAS_EXTENT(Inode)) {
        struct ext4_extent_header *header = (struct ext4_extent_header *)Inode->i_block;
        if (OwnData) return STATUS_NOT_SUPPORTED; /* Resize inode uses indirect blocks. */
        return ProtectExtentTree(Session, Inode, header, sizeof(Inode->i_block), header->eh_depth);
    }
    if (OwnData) {
        for (i = 0; i < 12; ++i) {
            if (!Inode->i_block[i]) continue;
            status = ProtectTreeBlock(Session, Inode->i_block[i]);
            if (!NT_SUCCESS(status)) return status;
        }
    }
    for (i = 12; i < 15; ++i) {
        status = ProtectIndirectTree(Session, Inode->i_block[i], i - 11, OwnData);
        if (!NT_SUCCESS(status)) return status;
    }
    return STATUS_SUCCESS;
}

static NTSTATUS WriteBlock(PVOID Context, BOOLEAN Journal, ULONGLONG Block, const UCHAR *Image)
{
    EXT4_VOLUME_TX *session = Context;
    if (Journal) {
        if (Block >= session->Io.JournalBlocks) return STATUS_INVALID_PARAMETER;
        Block = session->JournalMap[(ULONG)Block];
    } else if (!HomeBlock(session, Block)) return STATUS_INVALID_PARAMETER;
#ifdef EXT4_LAB_512N_SUPER
    if (!Journal && session->Io.LabSuperBase && Block == SUPER_BLOCK_OFFSET / session->Io.BlockBytes) {
        const EXT2_SUPER_BLOCK *sb = (const EXT2_SUPER_BLOCK *)(Image + SUPER_BLOCK_OFFSET % session->Io.BlockBytes);
        NTSTATUS status = Ext4LabValidateSuperImage(&session->Io, Image,
            !!(sb->s_feature_incompat & EXT4_FEATURE_INCOMPAT_RECOVER));
        if (!NT_SUCCESS(status)) return status;
    }
#endif
    return Ext4AtomicWrite(session->AtomicIo, session->Io.BlockBytes, Block, Image);
}

static NTSTATUS FlushDevice(PVOID Context)
{
    EXT4_VOLUME_TX *session = Context;
    return Ext4AtomicFlush(session->AtomicIo);
}

static VOID SiftDown(ULONG *Blocks, ULONG Root, ULONG Count)
{
    for (;;) {
        ULONG child = Root * 2 + 1, temporary;
        if (child >= Count) return;
        if (child + 1 < Count && Blocks[child] < Blocks[child + 1]) ++child;
        if (Blocks[Root] >= Blocks[child]) return;
        temporary = Blocks[Root]; Blocks[Root] = Blocks[child]; Blocks[child] = temporary;
        Root = child;
    }
}

static VOID SortBlocks(ULONG *Blocks, ULONG Count)
{
    ULONG i, temporary;
    for (i = Count / 2; i > 0; --i) SiftDown(Blocks, i - 1, Count);
    for (i = Count - 1; i > 0; --i) {
        temporary = Blocks[0]; Blocks[0] = Blocks[i]; Blocks[i] = temporary;
        SiftDown(Blocks, 0, i);
    }
}

static NTSTATUS MapJournal(EXT4_VOLUME_TX *Session)
{
    PEXT2_VCB Vcb = Session->Vcb;
    PEXT2_MCB journal;
    ULONGLONG length;
    ULONG count, i;
    NTSTATUS status = STATUS_DISK_CORRUPT_ERROR;
    journal = Ext2LoadInternalJournal(Vcb, Vcb->SuperBlock->s_journal_inum);
    if (!journal) return STATUS_DISK_CORRUPT_ERROR;
    length = journal->Inode.i_size;
    if (!S_ISREG(journal->Inode.i_mode) || journal->Inode.i_nlink != 1 ||
        !length || length % Vcb->BlockSize ||
        length / Vcb->BlockSize > MAXULONG / (2 * sizeof(ULONG))) goto done;
    count = (ULONG)(length / Vcb->BlockSize);
    Session->JournalMap = Ext2AllocatePool(NonPagedPool, (SIZE_T)count * 2 * sizeof(ULONG), EXT4_VOLUME_TX_TAG);
    if (!Session->JournalMap) { status = STATUS_INSUFFICIENT_RESOURCES; goto done; }
    Session->JournalSorted = Session->JournalMap + count;
    Session->Io.JournalBlocks = count;
    for (i = 0; i < count; ++i) {
        ULONG home = 0, run = 0;
        status = Ext2BlockMap(NULL, Vcb, journal, i, FALSE, &home, &run);
        if (!NT_SUCCESS(status)) goto done;
        if (!home || home >= Session->Io.FsBlocks || !run || StructuralMetadata(Session, home)) {
            status = STATUS_DISK_CORRUPT_ERROR; goto done;
        }
        Session->JournalMap[i] = Session->JournalSorted[i] = home;
    }
    SortBlocks(Session->JournalSorted, count);
    for (i = 1; i < count; ++i) {
        if (Session->JournalSorted[i] == Session->JournalSorted[i - 1]) {
            status = STATUS_DISK_CORRUPT_ERROR; goto done;
        }
    }
    status = Ext4RawVolumeRead(Vcb, Session->JournalMap[0], Session->JournalSuper);
    if (NT_SUCCESS(status)) status = Ext4CheckJournalFormat(Session->JournalSuper, Vcb->BlockSize, count, TRUE);
    if (NT_SUCCESS(status)) status = ProtectInodeTree(Session, &journal->Inode, FALSE);
done:
    Ext2FreeMcb(Vcb, journal);
    if (NT_SUCCESS(status) && (Vcb->SuperBlock->s_feature_compat & EXT4_FEATURE_COMPAT_RESIZE_INODE)) {
        PEXT2_MCB resize = Ext2LoadInternalJournal(Vcb, 7);
        if (!resize) return STATUS_DISK_CORRUPT_ERROR;
        status = ProtectInodeTree(Session, &resize->Inode, TRUE);
        Ext2FreeMcb(Vcb, resize);
    }
    if (NT_SUCCESS(status)) MergeReserved(Session);
    return status;
}

static NTSTATUS PinSuperBlock(EXT4_VOLUME_TX *Session, PVOID *Bcb, PVOID *Cached)
{
    LARGE_INTEGER offset;
    NTSTATUS status = STATUS_SUCCESS;
    ULONG bytes = Session->Io.BlockBytes;
    *Bcb = NULL;
    *Cached = NULL;
    if (!Session->Vcb->Volume) return STATUS_INVALID_DEVICE_STATE;
    offset.QuadPart = (SUPER_BLOCK_OFFSET / bytes) * bytes;
    __try {
        if (!CcPinRead(Session->Vcb->Volume, &offset, bytes, PIN_WAIT, Bcb, Cached))
            status = STATUS_INSUFFICIENT_RESOURCES;
        else if (RtlCompareMemory(*Cached, Session->SuperBlock, bytes) != bytes)
            status = STATUS_VERIFY_REQUIRED;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        status = GetExceptionCode();
    }
    return status;
}

static NTSTATUS ProtectOrphanFile(EXT4_VOLUME_TX *Session)
{
    ULONG *blocks = NULL, count = 0, i;
    NTSTATUS status = Ext4CheckEmptyOrphanFile(Session->Vcb, &blocks, &count);
    if (!NT_SUCCESS(status)) return status;
    for (i = 0; i < count; ++i) {
        if (!HomeBlock(Session, blocks[i]) || StructuralMetadata(Session, blocks[i])) {
            status = STATUS_DISK_CORRUPT_ERROR; goto done;
        }
    }
    for (i = 0; i < count; ++i) {
        status = ReserveRange(Session, blocks[i], 1);
        if (!NT_SUCCESS(status)) goto done;
    }
    if (count) MergeReserved(Session);
done:
    Ext4FreeOrphanCheckBlocks(blocks);
    return status;
}

NTSTATUS Ext4StartVolumeTx(PEXT2_VCB Vcb, EXT4_VOLUME_TX **Session)
{
    EXT4_VOLUME_TX *session;
    EXT2_MOUNT_GEOMETRY geometry;
    PEXT2_SUPER_BLOCK sb;
    NTSTATUS status;
    ULONG bytes;
    PVOID superBcb = NULL, cachedSuper = NULL;
    if (!Vcb || !Session || !Vcb->SuperBlock || !Vcb->TargetDeviceObject) return STATUS_INVALID_PARAMETER;
    *Session = NULL;
#ifdef EXT4_LAB_512N_SUPER
    status = Ext4LabCheckRecoveryStart(Vcb->SuperBlock);
    if (!NT_SUCCESS(status)) return status;
    if (Vcb->SuperBlock->s_feature_incompat & EXT4_FEATURE_INCOMPAT_RECOVER) return STATUS_VOLUME_DIRTY;
#endif
    status = Ext2CheckMount(Vcb->SuperBlock, Vcb->DiskGeometry.BytesPerSector,
        Vcb->PartitionInformation.PartitionLength.QuadPart, &geometry);
    if (!NT_SUCCESS(status)) return status;
    if (geometry.ReadOnly || geometry.BlockSize != Vcb->BlockSize) return STATUS_NOT_SUPPORTED;
    session = Ext2AllocatePool(NonPagedPool, sizeof(*session), EXT4_VOLUME_TX_TAG);
    if (!session) return STATUS_INSUFFICIENT_RESOURCES;
    RtlZeroMemory(session, sizeof(*session));
    status = ExInitializeResourceLite(&session->Resource);
    if (!NT_SUCCESS(status)) { Ext2FreePool(session, EXT4_VOLUME_TX_TAG); return status; }
    session->Vcb = Vcb;
    session->References = 1;
    session->Device = Vcb->TargetDeviceObject;
    ObReferenceObject(session->Device);
    session->PartitionBytes = Vcb->PartitionInformation.PartitionLength.QuadPart;
    session->AtomicIo = Ext4ReferenceAtomicIo(Vcb);
    if (!session->AtomicIo) { status = STATUS_NOT_SUPPORTED; goto failed; }
    session->MappedWritesAllowed = (Vcb->SuperBlock->s_default_mount_opts & EXT4_DEFM_JMODE) == 0 ||
        (Vcb->SuperBlock->s_default_mount_opts & EXT4_DEFM_JMODE) == EXT4_DEFM_JMODE_ORDERED;
    {
        ULONG i;
        const UCHAR *options = Vcb->SuperBlock->s_mount_opts;
        for (i = 0; i < sizeof(Vcb->SuperBlock->s_mount_opts); ++i) {
            if ((i + 12 <= sizeof(Vcb->SuperBlock->s_mount_opts) &&
                 RtlCompareMemory(options + i, "data=journal", 12) == 12) ||
                (i + 14 <= sizeof(Vcb->SuperBlock->s_mount_opts) &&
                 RtlCompareMemory(options + i, "data=writeback", 14) == 14))
                session->MappedWritesAllowed = FALSE;
        }
    }
    bytes = Vcb->BlockSize;
    session->Io.Context = session;
    session->Io.BlockBytes = bytes;
    session->Io.FsBlocks = ext3_blocks_count(Vcb->SuperBlock);
    session->Io.Write = WriteBlock;
    session->Io.FlushDevice = FlushDevice;
    session->Io.IsHomeBlock = HomeBlock;
    session->JournalSuper = Ext2AllocatePool(NonPagedPool, bytes * 5, EXT4_VOLUME_TX_TAG);
    if (!session->JournalSuper) { status = STATUS_INSUFFICIENT_RESOURCES; goto failed; }
    session->Scratch = session->JournalSuper + bytes;
    session->SuperBlock = session->Scratch + 3 * bytes;
    status = ReserveMetadata(session);
    if (!NT_SUCCESS(status)) goto failed;
    status = MapJournal(session);
    if (!NT_SUCCESS(status)) goto failed;
    status = ProtectOrphanFile(session);
    if (!NT_SUCCESS(status)) goto failed;
    status = Ext4RawVolumeRead(Vcb, SUPER_BLOCK_OFFSET / bytes, session->SuperBlock);
    if (!NT_SUCCESS(status)) goto failed;
    sb = (PEXT2_SUPER_BLOCK)(session->SuperBlock + SUPER_BLOCK_OFFSET % bytes);
    if (RtlCompareMemory(sb, Vcb->SuperBlock, sizeof(*sb)) != sizeof(*sb)) {
        status = STATUS_VERIFY_REQUIRED; goto failed;
    }
#ifdef EXT4_LAB_512N_SUPER
    if (Ext4AtomicLabSuper(session->AtomicIo)) {
        if (bytes != 4096 || !Ext4LabSuperMatches(sb)) { status = STATUS_NOT_SUPPORTED; goto failed; }
        RtlCopyMemory(&session->LabSuperBaseline, sb, sizeof(*sb));
        session->Io.LabSuperBase = &session->LabSuperBaseline;
    }
#endif
    status = PinSuperBlock(session, &superBcb, &cachedSuper);
    if (!NT_SUCCESS(status)) goto failed;
    status = Ext4SetRecoveryFlag(sb, TRUE);
    if (!NT_SUCCESS(status)) goto failed;
#ifdef EXT4_LAB_512N_SUPER
    if (session->Io.LabSuperBase) {
        status = Ext4LabEncodeSuperTransition(session->Io.LabSuperBase, sb);
        if (!NT_SUCCESS(status)) goto failed;
        status = Ext4LabValidateSuperImage(&session->Io, session->SuperBlock, TRUE);
        if (!NT_SUCCESS(status)) goto failed;
    }
#endif
    status = Ext4RawVolumeWrite(Vcb, SUPER_BLOCK_OFFSET / bytes, session->SuperBlock);
    if (NT_SUCCESS(status)) status = Ext2FlushDevice(Vcb);
    if (!NT_SUCCESS(status)) goto failed;
    RtlCopyMemory(Vcb->SuperBlock, sb, sizeof(*sb));
    /* The disk image is already durable. Publish the same bytes through the
     * existing clean cache page without scheduling a second metadata write. */
    RtlCopyMemory(cachedSuper, session->SuperBlock, bytes);
    CcUnpinData(superBcb);
    *Session = session;
    return STATUS_SUCCESS;
failed:
    if (superBcb) CcUnpinData(superBcb);
    Ext4DestroyVolumeTx(session);
    return status;
}

NTSTATUS Ext4ReadVolumeBlock(EXT4_VOLUME_TX *Session, ULONGLONG Home, UCHAR *Image)
{
    NTSTATUS status;
    if (!Session || !Image || !HomeBlock(Session, Home)) return STATUS_INVALID_PARAMETER;
    ExAcquireResourceExclusiveLite(&Session->Resource, TRUE);
    if (Session->Io.State != 0) status = STATUS_VOLUME_DIRTY;
    else status = Ext4RawVolumeRead(Session->Vcb, Home, Image);
    ExReleaseResourceLite(&Session->Resource);
    return status;
}

NTSTATUS Ext4VolumeCommit(EXT4_VOLUME_TX *Session,
    const EXT4_TX_BLOCK *Data, ULONG DataCount, const EXT4_TX_BLOCK *Metadata, ULONG MetadataCount)
{
    LARGE_INTEGER time;
    ULONG low, high, i;
    NTSTATUS status;
    if (!Session) return STATUS_INVALID_PARAMETER;
    if ((DataCount && !Data) || !MetadataCount || !Metadata) return STATUS_INVALID_PARAMETER;
    for (i = 0; i < DataCount; ++i) {
        if (!Ext4VolumeDataBlock(Session, Data[i].Home)) return STATUS_DISK_CORRUPT_ERROR;
    }
    for (i = 0; i < MetadataCount; ++i) {
        if (Metadata[i].Home == SUPER_BLOCK_OFFSET / Session->Io.BlockBytes) {
            const EXT2_SUPER_BLOCK *sb;
            if (!Metadata[i].Image) return STATUS_INVALID_PARAMETER;
            sb = (const EXT2_SUPER_BLOCK *)(Metadata[i].Image + SUPER_BLOCK_OFFSET % Session->Io.BlockBytes);
            if (!(sb->s_feature_incompat & EXT4_FEATURE_INCOMPAT_RECOVER) ||
                RtlCompareMemory(sb->s_uuid, Session->Vcb->SuperBlock->s_uuid, sizeof(sb->s_uuid)) != sizeof(sb->s_uuid) ||
                ext3_blocks_count((PEXT2_SUPER_BLOCK)sb) != Session->Io.FsBlocks ||
                !ext4_superblock_csum_verify((PEXT2_SUPER_BLOCK)sb))
                return STATUS_DISK_CORRUPT_ERROR;
        }
    }
    ExAcquireResourceExclusiveLite(&Session->Resource, TRUE);
    KeQuerySystemTime(&time);
    Ext2TimeToSecondsSince1970(&time, &low, &high);
    Session->Io.CommitUnixSeconds = ((ULONGLONG)high << 32) | low;
    Session->Io.CommitNanoseconds = (ULONG)(time.QuadPart % TICKSPERSEC) * 100;
    status = Ext4CommitOrdered(&Session->Io, Session->JournalSuper, Data, DataCount,
        Metadata, MetadataCount, Session->Scratch, 3 * Session->Io.BlockBytes);
    if (Session->Io.State == 2) Ext4PoisonInodeCache(Session->Vcb);
    ExReleaseResourceLite(&Session->Resource);
    return status;
}

NTSTATUS Ext4FinishVolumeTx(EXT4_VOLUME_TX *Session)
{
    NTSTATUS status;
    ULONG bytes;
    PVOID superBcb = NULL, cachedSuper = NULL;
    if (!Session) return STATUS_INVALID_PARAMETER;
    ExAcquireResourceExclusiveLite(&Session->Resource, TRUE);
    if (Session->Removing || !Session->Vcb || Session->Io.State) {
        ExReleaseResourceLite(&Session->Resource);
        return STATUS_VOLUME_DIRTY;
    }
    if (Session->References != 1) {
        ExReleaseResourceLite(&Session->Resource);
        return STATUS_DEVICE_BUSY;
    }
    bytes = Session->Io.BlockBytes;
    status = Ext4RawVolumeRead(Session->Vcb, SUPER_BLOCK_OFFSET / bytes, Session->SuperBlock);
    if (NT_SUCCESS(status)) status = PinSuperBlock(Session, &superBcb, &cachedSuper);
    if (NT_SUCCESS(status)) status = Ext4FinishOrderedVolume(&Session->Io, Session->SuperBlock,
        Session->JournalSuper, Session->Scratch, 3 * bytes);
    if (NT_SUCCESS(status)) {
        RtlCopyMemory(Session->Vcb->SuperBlock,
            Session->SuperBlock + SUPER_BLOCK_OFFSET % bytes, sizeof(*Session->Vcb->SuperBlock));
        RtlCopyMemory(cachedSuper, Session->SuperBlock, bytes);
    }
    if (superBcb) CcUnpinData(superBcb);
    if (Session->Io.State == 2) Ext4PoisonInodeCache(Session->Vcb);
    ExReleaseResourceLite(&Session->Resource);
    return status;
}

NTSTATUS Ext4FlushVolumeTx(EXT4_VOLUME_TX *Session)
{
    NTSTATUS status;
    if (!Session) return STATUS_INVALID_PARAMETER;
    ExAcquireResourceExclusiveLite(&Session->Resource, TRUE);
    if (Session->Io.State == 3) status = STATUS_VOLUME_DISMOUNTED;
    else if (Session->Io.State) status = STATUS_VOLUME_DIRTY;
    else {
        status = FlushDevice(Session);
        if (!NT_SUCCESS(status)) {
            InterlockedExchange(&Session->Io.State, 2);
            Ext4PoisonInodeCache(Session->Vcb);
        }
    }
    ExReleaseResourceLite(&Session->Resource);
    return status;
}

VOID Ext4DestroyVolumeTx(EXT4_VOLUME_TX *Session)
{
    if (!Session) return;
    ExAcquireResourceExclusiveLite(&Session->Resource, TRUE);
    if (Session->Removing) { ExReleaseResourceLite(&Session->Resource); return; }
    Session->Removing = TRUE;
    if (Session->Io.State != 3) Ext4PoisonInodeCache(Session->Vcb);
    else if (Session->Vcb) Ext4InvalidateInodeCache(Session->Vcb);
    Session->Vcb = NULL;
    if (Session->Io.State != 3) InterlockedExchange(&Session->Io.State, 2);
    ExReleaseResourceLite(&Session->Resource);
    Ext4DereferenceVolumeTx(Session);
}

BOOLEAN Ext4ReferenceVolumeTx(EXT4_VOLUME_TX *Session)
{
    BOOLEAN retained = FALSE;
    if (!Session) return FALSE;
    ExAcquireResourceExclusiveLite(&Session->Resource, TRUE);
    if (!Session->Removing && Session->MappedWritesAllowed && !Session->Io.State && Session->References < MAXLONG) {
        InterlockedIncrement(&Session->References);
        retained = TRUE;
    }
    ExReleaseResourceLite(&Session->Resource);
    return retained;
}

VOID Ext4DereferenceVolumeTx(EXT4_VOLUME_TX *Session)
{
    if (!Session || InterlockedDecrement(&Session->References)) return;
    if (Session->JournalMap) Ext2FreePool(Session->JournalMap, EXT4_VOLUME_TX_TAG);
    if (Session->Reserved) Ext2FreePool(Session->Reserved, EXT4_VOLUME_TX_TAG);
    if (Session->JournalSuper) Ext2FreePool(Session->JournalSuper, EXT4_VOLUME_TX_TAG);
    if (Session->Device) ObDereferenceObject(Session->Device);
    Ext4DereferenceAtomicIo(Session->AtomicIo);
    ExDeleteResourceLite(&Session->Resource);
    Ext2FreePool(Session, EXT4_VOLUME_TX_TAG);
}

NTSTATUS Ext4WriteMappedBlocks(EXT4_VOLUME_TX *Session, const EXT4_TX_BLOCK *Data, ULONG Count)
{
    NTSTATUS status = STATUS_SUCCESS;
    ULONG i;
    if (!Session || !Data || !Count || KeGetCurrentIrql() != PASSIVE_LEVEL) return STATUS_INVALID_PARAMETER;
    ExAcquireResourceExclusiveLite(&Session->Resource, TRUE);
    if (Session->Removing || Session->Io.State) status = STATUS_VOLUME_DIRTY;
    else if (!Session->MappedWritesAllowed) status = STATUS_NOT_SUPPORTED;
    else {
        for (i = 0; i < Count; ++i) {
            if (!Data[i].Image || !Ext4VolumeDataBlock(Session, Data[i].Home) ||
                (i && Data[i - 1].Home >= Data[i].Home)) {
                status = STATUS_INVALID_PARAMETER;
                break;
            }
        }
        if (NT_SUCCESS(status)) {
            for (i = 0; i < Count; ++i) {
                status = Ext4AtomicWrite(Session->AtomicIo, Session->Io.BlockBytes,
                    Data[i].Home, Data[i].Image);
                if (!NT_SUCCESS(status)) break;
            }
            if (NT_SUCCESS(status)) status = FlushDevice(Session);
            if (!NT_SUCCESS(status)) {
                InterlockedExchange(&Session->Io.State, 2);
                Ext4PoisonInodeCache(Session->Vcb);
            }
        }
    }
    ExReleaseResourceLite(&Session->Resource);
    return status;
}
