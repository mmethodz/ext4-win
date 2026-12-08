/* Test-only logical I/O adapter extension. The mutation helpers are production
 * allocator/meta/JBD2 code. This adapter does not open a disk or device. */
static NTSTATUS TestFreeFile(PEXT2_VCB Vcb, struct inode *Node)
{
    EXT4_META_TX tx = {0};
    struct inode candidate = *Node;
    EXT4_EXTENT_HEADER *header = get_ext4_header(&candidate);
    EXT4_EXTENT *extent = (EXT4_EXTENT *)(header + 1);
    ULONG i;
    NTSTATUS status = STATUS_NOT_SUPPORTED;
    if (!S_ISREG(candidate.i_mode) || candidate.i_nlink != 1 ||
        candidate.i_flags != EXT4_EXTENTS_FL || header->eh_magic != EXT4_EXT_MAGIC ||
        header->eh_depth || header->eh_entries > 4) return status;
    __try {
        status = Ext4MetaTxInit(&tx, Vcb, 32);
        if (!NT_SUCCESS(status)) __leave;
        for (i = 0; i < header->eh_entries; ++i) {
            ULONGLONG home = ((ULONGLONG)extent[i].ee_start_hi << 32) | extent[i].ee_start_lo;
            if (!extent[i].ee_len || extent[i].ee_len > 32768) { status = STATUS_NOT_SUPPORTED; __leave; }
            status = Ext4FreeRun(Vcb, &tx, home, extent[i].ee_len);
            if (!NT_SUCCESS(status)) __leave;
        }
        if (!NT_SUCCESS(status)) __leave;
        RtlZeroMemory(extent, 4 * sizeof(*extent)); header->eh_entries = 0;
        candidate.i_size = candidate.i_blocks = 0;
        status = Ext4MetaTxInode(&tx, &candidate);
        if (NT_SUCCESS(status)) status = Ext4MetaTxCommit(&tx, NULL, 0);
    } __finally { Ext4MetaTxDestroy(&tx); }
    return status;
}

static void TestGdtSetup(PEXT2_VCB Vcb, PEXT2_SUPER_BLOCK Super)
{
    bs = Vcb->BlockSize = 1024u << Super->s_log_block_size;
    Vcb->SuperBlock = Super; Vcb->InodeSize = Super->s_inode_size;
    Vcb->sb.s_fs_info = &Vcb->sbi; Vcb->sb.s_priv = Vcb;
    Vcb->sb.s_blocksize = bs; Vcb->sb.s_blocksize_bits = 10 + Super->s_log_block_size;
    Vcb->sbi.s_es = Super; Vcb->sbi.s_inode_size = Super->s_inode_size;
    Vcb->sbi.s_desc_size = Super->s_feature_incompat & EXT4_FEATURE_INCOMPAT_64BIT ? Super->s_desc_size : 32;
    Vcb->sbi.s_desc_per_block = bs / Vcb->sbi.s_desc_size;
    Vcb->sbi.s_blocks_per_group = Super->s_blocks_per_group;
    Vcb->sbi.s_clusters_per_group = Super->s_clusters_per_group;
    Vcb->sbi.s_inodes_per_group = Super->s_inodes_per_group;
    Vcb->sbi.s_groups_count = (ULONG)((ext3_blocks_count(Super) - Super->s_first_data_block +
        Super->s_blocks_per_group - 1) / Super->s_blocks_per_group);
    Vcb->sbi.s_itb_per_group = Super->s_inodes_per_group * Super->s_inode_size / bs;
    Vcb->sbi.s_csum_seed = crc32c(~0u, Super->s_uuid, 16);
}

BOOLEAN TestGdtChecksum(PEXT2_SUPER_BLOCK Super, struct ext4_group_desc *Descriptor, ULONG Group, BOOLEAN Set)
{
    PEXT2_VCB vcb = Ext2AllocatePool(NonPagedPool, sizeof(*vcb), 0);
    BOOLEAN good = FALSE;
    if (!vcb) return FALSE;
    TestGdtSetup(vcb, Super);
    if (Set) ext4_group_desc_csum_set(&vcb->sb, Group, Descriptor);
    good = ext4_group_desc_csum_verify(&vcb->sb, Group, Descriptor);
    Ext2FreePool(vcb, 0);
    return good;
}

BOOLEAN TestGdtDescriptors(PUCHAR Image, ULONGLONG Size)
{
    PEXT2_VCB vcb = Ext2AllocatePool(NonPagedPool, sizeof(*vcb), 0);
    BOOLEAN good = FALSE;
    if (!vcb || Size < 2048) goto done;
    disk = cache = Image; diskBytes = Size;
    TestGdtSetup(vcb, (PEXT2_SUPER_BLOCK)(Image + 1024));
    good = ext4_check_descriptors(&vcb->sb) != 0;
done:
    Ext2FreePool(vcb, 0); cache = disk = NULL;
    return good;
}
