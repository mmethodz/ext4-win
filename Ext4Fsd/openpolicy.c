/* SPDX-License-Identifier: GPL-2.0-only */
#include "ext2fs.h"
#include "ext4open.h"
#include "ext4identity_cache.h"

/* ext4-win, 2026-12-01: check the captured subject at open time, including
 * impersonation and restricted tokens. The role bits are private to this ACL. */
static SECURITY_DESCRIPTOR OpenPolicy;
static ULONG OpenAcl[(sizeof(ACL) + 3 * (sizeof(ACCESS_ALLOWED_ACE) + SECURITY_MAX_SID_SIZE)
                      + sizeof(ULONG) - 1) / sizeof(ULONG)];

PSECURITY_DESCRIPTOR Ext2OpenDescriptor(VOID)
{
    return &OpenPolicy;
}

NTSTATUS Ext2InitializeOpenPolicy(PSID systemSid, PSID adminsSid, PSID authenticatedSid)
{
    PACL acl = (PACL)OpenAcl;
    NTSTATUS status;
    status = RtlCreateSecurityDescriptor(&OpenPolicy, SECURITY_DESCRIPTOR_REVISION);
    if (!NT_SUCCESS(status)) return status;
    status = RtlSetOwnerSecurityDescriptor(&OpenPolicy, systemSid, FALSE);
    if (!NT_SUCCESS(status)) return status;
    status = RtlSetGroupSecurityDescriptor(&OpenPolicy, adminsSid, FALSE);
    if (!NT_SUCCESS(status)) return status;
    status = RtlCreateAcl(acl, sizeof(OpenAcl), ACL_REVISION);
    if (!NT_SUCCESS(status)) return status;
    status = RtlAddAccessAllowedAce(acl, ACL_REVISION, EXT2_ROLE_ROOT, systemSid);
    if (!NT_SUCCESS(status)) return status;
    status = RtlAddAccessAllowedAce(acl, ACL_REVISION, EXT2_ROLE_ROOT, adminsSid);
    if (!NT_SUCCESS(status)) return status;
    status = RtlAddAccessAllowedAce(acl, ACL_REVISION, EXT2_ROLE_PUBLIC, authenticatedSid);
    if (!NT_SUCCESS(status)) return status;
    status = RtlSetDaclSecurityDescriptor(&OpenPolicy, TRUE, acl, FALSE);
    if (NT_SUCCESS(status)) Ext4InvalidateIdentityCache();
    return status;
}

BOOLEAN Ext2PublicOpenAllowed(ACCESS_MASK desired, ULONG options, UCHAR flags, ULONG eaLength)
{
    return !(desired & ~(FILE_GENERIC_READ | FILE_GENERIC_EXECUTE)) &&
           (options >> 24) == FILE_OPEN &&
           !(options & (FILE_DELETE_ON_CLOSE | FILE_OPEN_BY_FILE_ID)) &&
           !(flags & (SL_OPEN_TARGET_DIRECTORY | SL_OPEN_PAGING_FILE)) && !eaLength;
}

BOOLEAN Ext4WritableOpenAllowed(ACCESS_MASK desired, ULONG options, UCHAR flags, ULONG eaLength)
{
    ULONG disposition = options >> 24;
    BOOLEAN target = !!(flags & SL_OPEN_TARGET_DIRECTORY);
    ACCESS_MASK allowed = FILE_GENERIC_READ | FILE_GENERIC_EXECUTE | FILE_GENERIC_WRITE |
        (target ? FILE_DELETE_CHILD : DELETE);
    return !(desired & ~allowed) &&
           (disposition == FILE_OPEN || disposition == FILE_CREATE || disposition == FILE_OPEN_IF ||
            disposition == FILE_OVERWRITE || disposition == FILE_OVERWRITE_IF) &&
           ((disposition != FILE_OVERWRITE && disposition != FILE_OVERWRITE_IF) ||
            ((desired & FILE_WRITE_DATA) && !(options & FILE_DIRECTORY_FILE))) &&
           !(options & (FILE_DELETE_ON_CLOSE | FILE_OPEN_BY_FILE_ID)) &&
           !(flags & SL_OPEN_PAGING_FILE) &&
           (!target || disposition == FILE_OPEN) && !eaLength;
}

BOOLEAN Ext4WritableDataInodeAllowed(const struct inode *inode)
{
    /* Each remaining flag either affects data encoding, requires another
     * metadata transaction, or has semantics this write path cannot preserve. */
    const ULONG allowed = EXT4_EXTENTS_FL | EXT4_SYNC_FL | EXT4_NODUMP_FL | EXT4_NOATIME_FL;
    return inode->i_sb && Ext4UserInodeNumber(EXT4_SB(inode->i_sb)->s_es, inode->i_ino) &&
           S_ISREG(inode->i_mode) && inode->i_nlink >= 1 &&
           !inode->i_needs_acl && !inode->i_file_acl && !(inode->i_flags & ~allowed) &&
           !(inode->i_mode & (S_ISUID | S_ISGID));
}

BOOLEAN Ext4WritableInodeAllowed(const struct inode *inode)
{
    return inode->i_nlink == 1 && Ext4WritableDataInodeAllowed(inode);
}

BOOLEAN Ext4UserInodeNumber(const EXT2_SUPER_BLOCK *Super, ULONG Number)
{
    ULONG orphan;
    if (!Super || Number < max(EXT4_GOOD_OLD_FIRST_INO, Super->s_first_ino) ||
        Number > Super->s_inodes_count || Number == Super->s_journal_inum ||
        Number == Super->s_usr_quota_inum || Number == Super->s_grp_quota_inum ||
        Number == Super->s_prj_quota_inum || Number == Super->s_lpf_ino)
        return FALSE;
    /* s_orphan_file_inum occupies offset 0x280 in the current disk format.
     * The retained Linux structure names this region s_reserved. */
    RtlCopyMemory(&orphan, (const UCHAR *)Super + 0x280, sizeof(orphan));
    return Number != orphan;
}

BOOLEAN Ext4DeletableInodeAllowed(const struct inode *Inode)
{
    if (Ext4WritableInodeAllowed(Inode)) return TRUE;
    return Inode->i_sb && Ext4UserInodeNumber(EXT4_SB(Inode->i_sb)->s_es, Inode->i_ino) &&
           S_ISDIR(Inode->i_mode) && Inode->i_nlink == 2 &&
           Inode->i_flags == EXT4_EXTENTS_FL && !Inode->i_file_acl && !Inode->i_needs_acl;
}

ULONG Ext4RequiredMode(ACCESS_MASK desired, BOOLEAN directory)
{
    ULONG required = 0;
    if (desired & (FILE_READ_DATA | FILE_READ_EA)) required |= 4;
    if (desired & (FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_WRITE_EA | FILE_WRITE_ATTRIBUTES)) required |= 2;
    if (desired & FILE_EXECUTE) required |= 1;
    if (directory && (required & 6)) required |= 1;
    return required;
}

BOOLEAN Ext2ReaderAllowed(PEXT2_IRP_CONTEXT context, struct inode *inode, ULONG required)
{
    ULONG bits = inode->i_mode;
    if ((!S_ISREG(bits) && !S_ISDIR(bits)) || inode->i_needs_acl) return FALSE;
    if (context->ReaderIds.Uid != EXT4CTL_NO_ID) {
        if (context->ReaderIds.Uid == inode->i_uid) bits >>= 6;
        else if (context->ReaderIds.Gid == inode->i_gid) bits >>= 3;
        /* The mapping does not contain Linux supplementary groups. Membership
         * could select a more restrictive group class instead of other, so an
         * unknown non-owner group match must satisfy both possible classes. */
        else bits &= bits >> 3;
    }
    return (bits & required) == required;
}


int Ext4Utf8NamesEqual(const UCHAR *First, ULONG FirstBytes, const UCHAR *Second, ULONG SecondBytes)
{
    WCHAR firstName[255], secondName[255];
    UNICODE_STRING a, b;
    ULONG firstLength = 0, secondLength = 0;
    if (!First || !Second || !FirstBytes || !SecondBytes || FirstBytes > 255 || SecondBytes > 255)
        return FALSE;
    if (Ext4DecodeUtf8(First, FirstBytes, firstName, sizeof(firstName), &firstLength) != STATUS_SUCCESS ||
        Ext4DecodeUtf8(Second, SecondBytes, secondName, sizeof(secondName), &secondLength) != STATUS_SUCCESS)
        return FALSE;
    a.Buffer = firstName; a.Length = a.MaximumLength = (USHORT)firstLength;
    b.Buffer = secondName; b.Length = b.MaximumLength = (USHORT)secondLength;
    return RtlEqualUnicodeString(&a, &b, TRUE);
}

NTSTATUS Ext4EncodeUtf8(const WCHAR *Input, ULONG InputBytes, UCHAR *Output, ULONG Capacity, ULONG *Bytes)
{
    NTSTATUS status;
    if (!Input || !Bytes || (InputBytes & 1)) return STATUS_OBJECT_NAME_INVALID;
    *Bytes = 0;
    status = RtlUnicodeToUTF8N((PCHAR)Output, Capacity, Bytes, Input, InputBytes);
    if (status != STATUS_SUCCESS) { *Bytes = 0; return STATUS_OBJECT_NAME_INVALID; }
    return STATUS_SUCCESS;
}

NTSTATUS Ext4DecodeUtf8(const UCHAR *Input, ULONG InputBytes, WCHAR *Output, ULONG Capacity, ULONG *Bytes)
{
    NTSTATUS status;
    if (!Input || !Bytes) return STATUS_OBJECT_NAME_INVALID;
    *Bytes = 0;
    status = RtlUTF8ToUnicodeN(Output, Capacity, Bytes, (PCCH)Input, InputBytes);
    if (status != STATUS_SUCCESS) { *Bytes = 0; return STATUS_OBJECT_NAME_INVALID; }
    return STATUS_SUCCESS;
}

NTSTATUS Ext4NamespaceName(const UNICODE_STRING *Name, UCHAR Utf8[255], ULONG *Bytes)
{
    ULONG i, bytes;
    NTSTATUS status;
    if (!Name || !Name->Buffer || !Utf8 || !Bytes || Name->Length > Name->MaximumLength)
        return STATUS_INVALID_PARAMETER;
    bytes = Name->Length / sizeof(WCHAR);
    if ((Name->Length & 1) || !bytes || bytes > 255) return STATUS_OBJECT_NAME_INVALID;
    for (i = 0; i < bytes; ++i) {
        WCHAR c = Name->Buffer[i];
        if (c < 32 || c == 0x7f || c == '/' || c == '\\' || c == ':' ||
            c == '*' || c == '?' || c == '"' || c == '<' || c == '>' || c == '|')
            return STATUS_OBJECT_NAME_INVALID;
    }
    if ((bytes == 1 && Name->Buffer[0] == '.') ||
        (bytes == 2 && Name->Buffer[0] == '.' && Name->Buffer[1] == '.'))
        return STATUS_OBJECT_NAME_INVALID;
    status = Ext4EncodeUtf8(Name->Buffer, Name->Length, Utf8, 255, &bytes);
    if (status != STATUS_SUCCESS || !bytes || bytes > 255) return STATUS_OBJECT_NAME_INVALID;
    *Bytes = bytes;
    return STATUS_SUCCESS;
}

