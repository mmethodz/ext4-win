/* Frozen pre-cache access.c subject-role path for differential host tests. */
static ULONG BaselineSubjectRole(PSECURITY_SUBJECT_CONTEXT subject, EXT4_IDS *ids)
{
    ACCESS_MASK granted = 0;
    NTSTATUS status;
    BOOLEAN allowed;
    PACCESS_TOKEN token;
    PTOKEN_USER user = NULL;

    ids->Uid = ids->Gid = EXT4CTL_NO_ID;
    SeLockSubjectContext(subject);
    allowed = SeAccessCheck(Ext2OpenDescriptor(), subject, TRUE, MAXIMUM_ALLOWED, 0, NULL,
                            IoGetFileObjectGenericMapping(), UserMode, &granted, &status);
    token = SeQuerySubjectContextToken(subject);
    if (allowed && SeTokenIsRestricted(token)) allowed = FALSE;
    if (allowed && !(granted & EXT2_ROLE_ROOT) && (granted & EXT2_ROLE_PUBLIC)) {
        status = SeQueryInformationToken(token, TokenUser, (PVOID *)&user);
        allowed = NT_SUCCESS(status);
    }
    SeUnlockSubjectContext(subject);
    if (user) {
        Ext2LookupIds(user->User.Sid, ids);
        ExFreePool(user);
    }
    if (!allowed) return 0;
    return (granted & EXT2_ROLE_ROOT) ? EXT2_ROLE_ROOT : (granted & EXT2_ROLE_PUBLIC);
}
