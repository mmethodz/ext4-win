/* SPDX-License-Identifier: GPL-2.0-only */
#pragma once

/* Research encoding only. Production builds return FALSE / NOT_SUPPORTED.
 * A lab build is bound to an explicit UUID and EXT4LAB512N_TEST volume label. */
BOOLEAN Ext4LabSuperMatches(const EXT2_SUPER_BLOCK *Super);
NTSTATUS Ext4LabEncodeSuperTransition(const EXT2_SUPER_BLOCK *Before,
                                    EXT2_SUPER_BLOCK *Candidate);
