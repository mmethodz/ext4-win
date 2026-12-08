/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef EXT4_OPEN_POLICY_H
#define EXT4_OPEN_POLICY_H

BOOLEAN Ext4WritableOpenAllowed(ACCESS_MASK desired, ULONG options, UCHAR flags, ULONG eaLength);
BOOLEAN Ext4WritableInodeAllowed(const struct inode *inode);
BOOLEAN Ext4WritableDataInodeAllowed(const struct inode *inode);
ULONG Ext4RequiredMode(ACCESS_MASK desired, BOOLEAN directory);
ULONG Ext4CaptureCurrentRole(EXT4_IDS *ids);
NTSTATUS Ext4EncodeUtf8(const WCHAR *Input, ULONG InputBytes, UCHAR *Output, ULONG Capacity, ULONG *Bytes);
NTSTATUS Ext4DecodeUtf8(const UCHAR *Input, ULONG InputBytes, WCHAR *Output, ULONG Capacity, ULONG *Bytes);
BOOLEAN Ext4UserInodeNumber(const EXT2_SUPER_BLOCK *Super, ULONG Number);
BOOLEAN Ext4DeletableInodeAllowed(const struct inode *Inode);

#endif
