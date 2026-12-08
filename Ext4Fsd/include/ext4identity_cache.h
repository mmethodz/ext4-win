/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef EXT4_IDENTITY_CACHE_H
#define EXT4_IDENTITY_CACHE_H

/* Value identities only: no token object address or reference survives a call.
 * Both token objects matter while impersonating; the subject's effective
 * impersonation level is part of SeAccessCheck's context as well. TokenId names
 * the token instance; ModifiedId changes whenever that token is modified:
 * https://learn.microsoft.com/windows-hardware/drivers/ddi/ntifs/ns-ntifs-_token_statistics
 * Callers use PASSIVE_LEVEL in the normal filesystem critical region. */
typedef struct _EXT4_IDENTITY_KEY {
    LUID TokenId;
    LUID ModifiedId;
    LUID PrimaryTokenId;
    LUID PrimaryModifiedId;
    ULONG ImpersonationLevel;
    ULONG ClientTokenPresent;
} EXT4_IDENTITY_KEY;

#define EXT4_IDENTITY_CACHE_SLOTS 64u

BOOLEAN Ext4LookupIdentityCache(const EXT4_IDENTITY_KEY *Key, ULONG *Role, EXT4_IDS *Ids);
VOID Ext4ResolveIdentity(const EXT4_IDENTITY_KEY *Key, ULONG Role, PSID Sid, EXT4_IDS *Ids);
VOID Ext4InvalidateIdentityCache(VOID);
ULONGLONG Ext4IdentityGeneration(VOID);

#endif
