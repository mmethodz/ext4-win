# Native formatter engine

`tools/ext4format.cpp` serializes a standard ext4 filesystem directly through
caller-supplied, bounded write and durable-flush callbacks. It opens no paths and
spawns no process. The production CLI supplies an exclusive regular image or a
locked, dismounted partition. Formatting does not require Linux, WSL, mke2fs,
an installed Android SDK, or a separately loaded filesystem driver.

The engine uses 4 KiB filesystem blocks, 256-byte inodes, 32,768 blocks per
group and 8,192 inodes per group. All bitmap blocks and inode tables are
initialized; there are no lazy-initialization dependencies. An empty root has
mode 0755 and the supplied UID/GID. Reserved inodes 1–10 remain allocated, with
root at inode 2 and a contiguous internal journal at inode 8. Journal capacity
is 4–32 MiB according to filesystem size. Sparse-super groups 0, 1, and powers
of 3, 5 and 7 carry the standard superblock and complete descriptor backups.
The filesystem can leave a short final group unused when it cannot hold its
own initialized metadata. The plan reports that usable filesystem size.

| Storage profile | ext4 compatible | ext4 incompatible | ext4 read-only-compatible | JBD2 incompatible |
| --- | --- | --- | --- | --- |
| 512n, or an eligible fixed 512-byte logical NVMe namespace | `0x4` | `0xc2` | `0x43` | `0x3` |
| Verified 1, 2 or 4 KiB physical atomicity | `0x4` | `0xc2` | `0x443` | `0x13` |

These flags mean has_journal; filetype, extents and 64bit; sparse_super,
large_file and extra_isize; and, on the second profile, metadata_csum. Both
journals support revoke and 64-bit tags. The checksummed profile additionally
uses JBD2 checksum v3. This follows stock Linux's journal-feature setup: Linux
disables journal checksum v2/v3 without filesystem metadata_csum and enables
64-bit journal tags on a 64-bit filesystem. There are no private features,
private journal records, Linux sidecars, orphan files or htree indexes.

The upstream [Linux journal setup](https://kernel.googlesource.com/pub/scm/linux/kernel/git/torvalds/linux/+/e1055cbfd6eb578417f3ce983cf44462e8465267/fs/ext4/super.c)
selects checksum features in `set_journal_csum_feature_set` and enables 64-bit
journal tags in `ext4_load_and_init_journal`.

The caller supplies independently verified logical/physical sector sizes and
verifies that the partition starts at an atomic-sector boundary, including
controller alignment. Every sector must belong completely to the target.
The engine accepts a minimum size of 32 MiB and at most 2^32−1 blocks, matching
the driver's block-number interface. All callback writes are aligned 4 KiB
ranges, at most 1 MiB, and checked against the planned filesystem boundary.

Execution first invalidates and flushes the old primary superblock. It writes
the initialized allocation metadata, inode tables, root, zeroed journal and
backups, then flushes those structures before publishing the primary
superblock. A final durable flush is required for success. Any callback failure
stops immediately; a failed format is not reported as mountable or complete.
This sequencing does not make destructive formatting reversible.

The installed Android SDK's native mke2fs was considered. Its upstream Windows
I/O manager reopens the supplied pathname rather than accepting the CLI's
already locked handle. It therefore is not used as a runtime dependency.

## Independent checks

`python tests/build_formatter.py` builds only the formatter and regular-image
test adapter. `build/format-check/format_safety.exe` checks bounded transfers,
each injected write/flush failure, no-I/O invalid-geometry refusal and a
480 GiB metadata traversal. `format_image.exe NEW_IMAGE MiB ATOMIC_BYTES`
creates a disposable image exclusively.

`tests/check_native_format.py` runs in a private Linux mount namespace. It
requires clean read-only e2fsck before and after a stock Linux mount, allocation,
hard link, rename, fsync and unmount. It also checks that filesystem and journal
features are unchanged by Linux. Linux is an independent development oracle;
it is absent from the formatter's runtime path.

`tests/seed_native_format.py` adds reference files to a native-created image
through Linux, preserving its feature profile. `qemu_write_trace.py` can then
capture actual native Windows writes with `--physical-sector-size 512`.
`tests/check_native_format_trace.py` checks 512-byte prefix/suffix persistence
cuts of those writes through stock Linux journal recovery, expected file data
and ownership, another Linux write, and strict e2fsck. This model checks sector
cuts in issue order; general volatile-cache reordering is a separate test.

Format definitions: [Linux ext4 disk format](https://www.kernel.org/doc/html/latest/filesystems/ext4/index.html),
[JBD2 journal format](https://www.kernel.org/doc/html/latest/filesystems/ext4/journal.html).
