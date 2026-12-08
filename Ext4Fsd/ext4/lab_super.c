/* SPDX-License-Identifier: GPL-2.0-only */
#include "ext2fs.h"
#include "ext4lab_super.h"

#ifdef EXT4_LAB_512N_SUPER
#ifndef EXT4_LAB_512N_UUID
#error A research build must bind one explicitly generated lab filesystem UUID.
#endif
static const UCHAR LabUuid[16] = EXT4_LAB_512N_UUID;
static const UCHAR LabLabel[16] = "EXT4LAB512N_TEST";

/* Inverse of the CRC32C linear map from four LE patch bytes at offset196
 * to the syndrome of the 1020-byte checksum input. Derived independently by
 * GF(2) elimination; host tests compare with the Python elimination encoder. */
static const ULONG PatchInverse[32] = {
    0x7f1ef246u, 0xfe3de48cu, 0xf997bfe9u, 0xf6c30923u,
    0xe86a64b7u, 0xd538bf9fu, 0xaf9d09cfu, 0x5ad6656fu,
    0xb5accadeu, 0x6eb5e34du, 0xdd6bc69au, 0xbf3bfbc5u,
    0x7b9b817bu, 0xf73702f6u, 0xeb82731du, 0xd2e890cbu,
    0xa03d5767u, 0x4596d83fu, 0x8b2db07eu, 0x13b7160du,
    0x276e2c1au, 0x4edc5834u, 0x9db8b068u, 0x3e9d1621u,
    0x7d3a2c42u, 0xfa745884u, 0xf104c7f9u, 0xe7e5f903u,
    0xca2784f7u, 0x91a37f1fu, 0x26aa88cfu, 0x4d55119eu
};

static BOOLEAN MutableByte(ULONG Offset)
{
    return (Offset >= 12 && Offset < 20) || /* free block/inode counters */
           (Offset >= 44 && Offset < 54) || /* mount/write times and count */
           (Offset >= 96 && Offset < 100) || /* only RECOVER, checked separately */
           (Offset >= 196 && Offset < 200) || /* lab-only noncanonical padding */
           (Offset >= 344 && Offset < 348) || /* high free-block counter */
           (Offset >= 1020 && Offset < 1024); /* natural input checksum */
}
#endif

BOOLEAN Ext4LabSuperMatches(const EXT2_SUPER_BLOCK *Super)
{
#ifdef EXT4_LAB_512N_SUPER
    return Super && Super->s_magic == EXT2_SUPER_MAGIC &&
        (Super->s_feature_ro_compat & EXT4_FEATURE_RO_COMPAT_METADATA_CSUM) &&
        RtlCompareMemory(Super->s_uuid, LabUuid, sizeof(LabUuid)) == sizeof(LabUuid) &&
        RtlCompareMemory(Super->s_volume_name, LabLabel, sizeof(LabLabel)) == sizeof(LabLabel);
#else
    UNREFERENCED_PARAMETER(Super);
    return FALSE;
#endif
}

NTSTATUS Ext4LabEncodeSuperTransition(const EXT2_SUPER_BLOCK *Before,
                                    EXT2_SUPER_BLOCK *Candidate)
{
#ifdef EXT4_LAB_512N_SUPER
    EXT2_SUPER_BLOCK encoded;
    const UCHAR *old = (const UCHAR *)Before;
    const UCHAR *next = (const UCHAR *)Candidate;
    UCHAR *output = (UCHAR *)&encoded;
    ULONG i, pathLength = 0, syndrome, patch = 0;
    C_ASSERT(sizeof(encoded) == 1024);
    C_ASSERT(FIELD_OFFSET(EXT2_SUPER_BLOCK, s_last_mounted) == 136);
    C_ASSERT(FIELD_OFFSET(EXT2_SUPER_BLOCK, s_checksum) == 1020);
    if (!Before || !Candidate || !Ext4LabSuperMatches(Before) || !Ext4LabSuperMatches(Candidate))
        return STATUS_NOT_SUPPORTED;
    if (!ext4_superblock_csum_verify((PEXT2_SUPER_BLOCK)Before) ||
        !ext4_superblock_csum_verify(Candidate)) return STATUS_DISK_CORRUPT_ERROR;
    if (!(Before->s_state & EXT4_VALID_FS) || (Before->s_state & EXT4_ERROR_FS) ||
        Candidate->s_state != Before->s_state ||
        ((Candidate->s_feature_incompat ^ Before->s_feature_incompat) & ~EXT4_FEATURE_INCOMPAT_RECOVER))
        return STATUS_NOT_SUPPORTED;
    /* No second-sector field may be altered or interpreted as our scratch.
     * The checksum is the sole input exception and is restored below. */
    for (i = 0; i < sizeof(encoded); ++i)
        if (old[i] != next[i] && !MutableByte(i)) return STATUS_NOT_SUPPORTED;
    while (pathLength < 60 && Before->s_last_mounted[pathLength]) ++pathLength;
    if (pathLength == 60 || RtlCompareMemory(Before->s_last_mounted,
        Candidate->s_last_mounted, pathLength + 1) != pathLength + 1)
        return STATUS_NOT_SUPPORTED;
    RtlCopyMemory(&encoded, Candidate, sizeof(encoded));
    RtlZeroMemory(output + 196, sizeof(ULONG));
    syndrome = crc32c(~0u, output, 1020) ^ Before->s_checksum;
    for (i = 0; i < 32; ++i) if (syndrome & (1u << i)) patch ^= PatchInverse[i];
    *(UNALIGNED ULONG *)(output + 196) = patch;
    RtlCopyMemory(output + 512, old + 512, 512);
    if (!ext4_superblock_csum_verify(&encoded) ||
        RtlCompareMemory(output + 512, old + 512, 512) != 512)
        return STATUS_DISK_CORRUPT_ERROR;
    RtlCopyMemory(Candidate, &encoded, sizeof(encoded));
    return STATUS_SUCCESS;
#else
    UNREFERENCED_PARAMETER(Before);
    UNREFERENCED_PARAMETER(Candidate);
    return STATUS_NOT_SUPPORTED;
#endif
}
