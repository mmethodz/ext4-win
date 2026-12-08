/*
 * COPYRIGHT:        See COPYRIGHT.TXT
 * PROJECT:          Ext2 File System Driver for WinNT/2K/XP
 * FILE:             access.c
 * PROGRAMMER:       Matt Wu <mattwu@163.com>
 * HOMEPAGE:         http://www.ext2fsd.com
 * UPDATE HISTORY:
 */

/* INCLUDES *****************************************************************/

#include "ext2fs.h"
#include "ext4open.h"
#include "ext4identity_cache.h"

/* GLOBALS ***************************************************************/

extern PEXT2_GLOBAL Ext2Global;

static BOOLEAN TokenIdentity(PACCESS_TOKEN Token, LUID *Id, LUID *Modified)
{
    PTOKEN_STATISTICS statistics = NULL;
    NTSTATUS status = SeQueryInformationToken(Token, TokenStatistics, (PVOID *)&statistics);
    BOOLEAN valid = NT_SUCCESS(status) && statistics != NULL;
    if (valid) {
        *Id = statistics->TokenId;
        *Modified = statistics->ModifiedId;
    }
    if (statistics) ExFreePool(statistics);
    return valid;
}

static BOOLEAN SubjectIdentity(PSECURITY_SUBJECT_CONTEXT Subject, PACCESS_TOKEN Token,
    EXT4_IDENTITY_KEY *Key)
{
    RtlZeroMemory(Key, sizeof(*Key));
    if (!TokenIdentity(Token, &Key->TokenId, &Key->ModifiedId)) return FALSE;
    if (Subject->ClientToken) {
        Key->ClientTokenPresent = TRUE;
        Key->ImpersonationLevel = Subject->ImpersonationLevel;
        if (!Subject->PrimaryToken ||
            !TokenIdentity(Subject->PrimaryToken, &Key->PrimaryTokenId, &Key->PrimaryModifiedId))
            return FALSE;
    }
    return TRUE;
}

static ULONG Ext2SubjectRole(PSECURITY_SUBJECT_CONTEXT subject, EXT4_IDS *ids)
{
    ACCESS_MASK granted = 0;
    NTSTATUS status;
    BOOLEAN allowed;
    PACCESS_TOKEN token;
    PTOKEN_USER user = NULL;
    EXT4_IDENTITY_KEY key;
    BOOLEAN cacheable;
    ULONG role = 0;

    ids->Uid = ids->Gid = EXT4CTL_NO_ID;
    SeLockSubjectContext(subject);
    token = SeQuerySubjectContextToken(subject);
    /* Restriction checks remain live even for a warm token. A logon LUID or
     * token address alone cannot distinguish elevated/filtered/reused tokens. */
    if (!token || SeTokenIsRestricted(token)) {
        SeUnlockSubjectContext(subject);
        return 0;
    }
    cacheable = SubjectIdentity(subject, token, &key);
    if (cacheable && Ext4LookupIdentityCache(&key, &role, ids)) {
        SeUnlockSubjectContext(subject);
        return role;
    }
    allowed = SeAccessCheck(Ext2OpenDescriptor(), subject, TRUE, MAXIMUM_ALLOWED, 0, NULL,
                            IoGetFileObjectGenericMapping(), UserMode, &granted, &status);
    if (allowed && !(granted & EXT2_ROLE_ROOT) && (granted & EXT2_ROLE_PUBLIC)) {
        status = SeQueryInformationToken(token, TokenUser, (PVOID *)&user);
        allowed = NT_SUCCESS(status);
    }
    SeUnlockSubjectContext(subject);
    if (allowed) role = (granted & EXT2_ROLE_ROOT) ? EXT2_ROLE_ROOT : (granted & EXT2_ROLE_PUBLIC);
    if (role) Ext4ResolveIdentity(cacheable ? &key : NULL, role, user ? user->User.Sid : NULL, ids);
    if (user) {
        ExFreePool(user);
    }
    return role;
}

ULONG Ext2OpenRole(PIRP Irp, EXT4_IDS *ids)
{
    PIO_STACK_LOCATION sp = IoGetCurrentIrpStackLocation(Irp);
    ids->Uid = ids->Gid = EXT4CTL_NO_ID;
    if (Irp->RequestorMode == KernelMode && !FlagOn(sp->Flags, SL_FORCE_ACCESS_CHECK))
        return EXT2_ROLE_ROOT;
    if (!sp->Parameters.Create.SecurityContext || !sp->Parameters.Create.SecurityContext->AccessState)
        return 0;
    return Ext2SubjectRole(&sp->Parameters.Create.SecurityContext->AccessState->SubjectSecurityContext, ids);
}

ULONG Ext4CaptureCurrentRole(EXT4_IDS *ids)
{
    SECURITY_SUBJECT_CONTEXT subject;
    ULONG role;
    SeCaptureSubjectContext(&subject);
    role = Ext2SubjectRole(&subject, ids);
    SeReleaseSubjectContext(&subject);
    return role;
}

/* DEFINITIONS *************************************************************/

int Ext2CheckInodeAccess(PEXT2_VCB Vcb, struct inode *in, int attempt)
{
    int granted = 0;

    uid_t uid = Vcb->uid;
    gid_t gid = Vcb->gid;

    if (IsFlagOn(Vcb->Flags, VCB_USER_EIDS)) {
        uid = Vcb->euid;
        gid = Vcb->egid;
    }

    if (!uid || uid == in->i_uid) {
        /* grant all access for inode owner or root */
        granted = Ext2FileCanRead | Ext2FileCanWrite | Ext2FileCanExecute;
    } else if (gid == in->i_gid) {
        if (Ext2IsGroupReadOnly(in->i_mode))
            granted = Ext2FileCanRead | Ext2FileCanExecute;
        else if (Ext2IsGroupWritable(in->i_mode))
            granted = Ext2FileCanRead | Ext2FileCanWrite | Ext2FileCanExecute;
    } else {
        if (Ext2IsOtherReadOnly(in->i_mode))
            granted = Ext2FileCanRead | Ext2FileCanExecute;
        else if (Ext2IsOtherWritable(in->i_mode))
            granted = Ext2FileCanRead | Ext2FileCanWrite | Ext2FileCanExecute;

    }

    return IsFlagOn(granted, attempt);
}

int Ext2CheckFileAccess(PEXT2_VCB Vcb, PEXT2_MCB Mcb, int attempt)
{
    return Ext2CheckInodeAccess(Vcb, &Mcb->Inode, attempt);
}
