# Native ext4 for Windows

This x64 Windows filesystem driver mounts ext4 partitions on drive letters. Read-only is the default. An explicit writable mount sends supported Windows file operations through an ordered JBD2 transaction on the physical volume. The writable implementation is experimental. Use a disposable virtual disk for testing.

`ext4ctl format` creates a standard ext4 filesystem on a selected GPT data partition or in a raw image file. The Windows formatter initializes inode tables, allocation bitmaps, sparse backup superblocks and an internal Linux-compatible journal. A Linux installation and WSL are unnecessary to run the formatter or mount the resulting drive. [Formatting a partition or an image](FORMATTING.md)

On Windows Server 2025, ordinary file handles have created a regular file, allocated blocks, appended, truncated, extended through a sparse range, and flushed data. Completed guest runs also cover sector-aligned direct writes, coherence with an already-open reader, writable mapped data, exact case-distinct Linux names, and mapped-user write permissions. Stock Linux read the resulting files and metadata, wrote to the same filesystem, and passed a subsequent filesystem check.

For recursive folder-size queries, the driver reads unindexed directory records a block at a time and returns logical and allocated sizes with the directory entries. It caches verified inode metadata per mounted volume and reuses Windows token-to-UID mappings across opens. Each new open still checks the caller’s access. The read-only benchmark measures both a full directory walk and individual open/read/hash/close operations. [Small-file and folder-size measurements](docs/small-file-benchmark.md)

The implementation serializes native mutations per volume and checkpoints each committed batch. In unindexed directories it supports regular-file and directory creation, same-directory rename, regular-file unlink and empty-directory removal within its extent and inode limits. In a supported depth-zero Linux-indexed directory it can create a regular file in existing space in the hash-selected leaf, or unlink an existing single-link regular file, while keeping the index intact. A full selected leaf refuses creation before allocation; indexed directory creation, leaf splitting, index growth and indexed rename remain unsupported. The mounted guest exercised 96 long names in a growing unindexed directory, Unicode rename, sparse extension, unwritten reservation and an out-of-space rollback. Linux verified the resulting files after a cold Windows restart. Existing hard-linked files support in-place writes to initialized extents. Writable shared mappings require a single-link file with an initialized mapped range. General asynchronous writeback, cross-directory rename and full POSIX ACL evaluation remain open. [Indexed directory support, test evidence and limits](docs/indexed-unlink.md)

The on-disk contract is standard ext4 and JBD2 in both directions. After a clean Windows dismount, stock Linux must mount the disk normally. After a power loss, Linux must be able to replay committed work using the volume alone. The reverse handoff must recover Linux transactions before Windows exposes the namespace. Windows account mappings and persistent drive letters live on the Windows machine. [Linux ext4 journal format](https://docs.kernel.org/filesystems/ext4/journal.html)

A Windows guest using the fixture-bound research driver replayed a Linux journal on a generated checksummed 512n volume. An ordinary Windows account mapped to `1000:1000` appended to a mode-`0640` file and created a mode-`0644` file. An unmapped account received access denied on the protected file. A stock Ubuntu kernel then booted with that volume as its ext4 root, read the Windows-written data with the expected numeric owners and modes, and wrote as UID 1000. Strict Linux filesystem checks passed. The standard driver still requires a larger verified atomic write unit for writable mounts with metadata checksums. [Reproduce the Windows and Linux boot test](docs/mapped-linux-boot-test.md)

## Map a Windows user

From an elevated PowerShell in the package directory, use an existing local or domain user and the UID and primary GID from Linux. The names and numbers below are examples.

```powershell
.\ext4ctl.exe users map "EXAMPLE-PC\ExampleUser" --uid 1000 --gid 1000
.\ext4ctl.exe users list
.\ext4ctl.exe volumes list
```

Running `users map` again replaces that account's mapping. `users unmap "EXAMPLE-PC\ExampleUser"` removes it. Unmap also accepts a SID shown by `users list` if an account has since been deleted. Changes take effect on subsequent opens, including opens on mounted volumes. Existing handles keep their granted access. The mapping is machine-wide and survives a restart. Matching uses the Windows SID, so renaming an account preserves it.

Choose the numeric UID and GID used by the intended Linux account. For supported creation by an ordinary mapped process, the driver writes that UID and primary GID into the ext4 inode. Linux resolves those numbers through its own account database; it needs no Windows SID, registry mapping or driver-specific metadata. Existing files retain their stored owners and modes. Newly created regular files use mode `0644`; new directories use `0755`. A setgid parent supplies the group for either kind and a new directory also inherits setgid. General ownership/mode editing, Windows DACL translation and a configurable creation umask are not implemented.

An elevated administrator or LocalSystem uses the root role, so new files normally receive UID/GID `0:0`, with the same setgid-parent group inheritance. Run applications normally to create files under the account's mapped Linux identity. An unmapped ordinary account cannot create new files even where the directory's other-mode bits permit writing.

Linux ownership checks also cover a writer with UID `1000` and primary GID `100`. Files and directories received `1000:100` in an ordinary parent and `1000:2000` under a setgid parent owned by group `2000`. A new directory under the setgid parent received mode `2755`. Stock Linux tools verified the resulting inodes on filesystems with ordinary and explicitly seeded metadata checksums. [Ownership regression](tests/create_ownership.py)

| Windows caller | Access on the read-only volume |
|---|---|
| Ordinary process of a mapped user | Owner bits first, then a matching primary group. Otherwise each requested bit must be present in both group and other, because Linux supplementary membership is unknown. A mapped user can read their own mode-0600 file and search their own mode-0700 directory. |
| Ordinary authenticated user without a mapping | Other mode bits. |
| Elevated administrator or LocalSystem | Root read access, including private directories. Ordinary applications of a split-token administrator use the account mapping. |

Listing a directory requires read and search permission. Opening a known descendant requires search permission on each traversed directory. Ordinary file writes check the mapped UID and primary GID against owner, group or other mode bits. Writable operations have additional inode, link and directory-layout checks. Restricted Windows tokens are denied. Supplementary groups and POSIX ACL evaluation remain pending.

Without supplementary-group information, falling straight through to other bits could bypass a restrictive Linux group. For example, a mapping of UID/GID `1000:100` cannot read a file owned by `3000:2000` with mode `0004`: Linux would deny a member of group `2000`, even though other has read permission. Mode `0044` allows this read because both possible classes permit it. This conservative fallback can refuse some access Linux would grant to a known nonmember. Explicit supplementary-group configuration is not implemented. Owner matches, known primary-group matches, unmapped other-only access and the elevated root role retain their existing rules.

Ordinary opens refuse an existing POSIX access ACL rather than treating its group-mode mask as a permission grant. External xattrs remain conservatively unsupported for ordinary access. An inline directory default ACL has a separate creation restriction: mode-authorized reads, listing and traversal remain available, but creating any new child file or directory is refused, including for elevated administrators. Existing children keep their own access rules. Linux normally derives a new child's ACL and mode from that default ACL; inheritance must be implemented before these creates can succeed safely. [Linux ext4 ACL initialization](https://github.com/torvalds/linux/blob/v6.18/fs/ext4/acl.c#L264-L287)

`volumes list` shows disk and partition numbers, ext4 UUID, block size and mount mode for mounted filesystems. It also lists Linux-data partitions from Windows' partition tables, including their GPT partition GUIDs. A partition type alone cannot distinguish ext4 from another Linux filesystem.

## Symbolic links

On a merged `/usr` installation mounted at `L:`, `L:\bin` follows the Linux link `bin -> usr/bin`, and `L:\lib` follows `lib -> usr/lib`. You can enter either directory in Explorer or use it from the shell.

```powershell
Get-ChildItem -LiteralPath 'L:\bin'
Set-Location -LiteralPath 'L:\lib'
```

In Command Prompt, `cd /d L:\bin` enters the linked directory and `dir /b` lists its children. With an older driver that shows `bin` and `lib` as files, use `L:\usr\bin` and `L:\usr\lib` until you upgrade the Windows driver. The existing links on the Linux disk already contain the correct targets.

Relative targets start at the link's containing directory. Absolute targets start at the root of the same ext4 volume. Each target component uses Linux spelling and the caller's directory search permissions. Directory listings and link inspection report a reparse point and mark it as a directory when the caller can reach a searchable directory target. A dangling link remains visible. An ordinary file open follows the link to its target. [Windows symbolic link behavior](https://learn.microsoft.com/en-us/windows/win32/fileio/symbolic-link-effects-on-file-systems-functions)

The driver reads UTF-8 targets stored in the inode or in a data block. It refuses target names that cannot be represented safely as Windows path components, encrypted or inline-data-format links, and creation or deletion of link objects. In a sticky, world-writable directory, following a link requires the link owner to match the caller or the directory owner. [Linux protected symlinks](https://docs.kernel.org/admin-guide/sysctl/fs.html#protected-symlinks)

A lookup follows up to 40 links in total. The kernel stack guard allows at most eight nested targets. Link cycles and longer chains fail the open, while the link itself can still be inspected.

On Windows Server 2025 x64, upgrading `0.71.1.3` to `0.71.1.6` restored the permanent read-only letter and UID/GID mapping after restart. PowerShell and `cmd.exe` both entered `bin`, listed its children and read a file through it. Win32 reported the directory and reparse-point attributes together. The complete read-only test disk matched its original SHA-256. On a separate writable disk, the mapped user appended and flushed through a file symlink. After a cold Windows boot, Linux verified the target's contents, owner and mode, all 36 link inodes and their targets, and a clean `e2fsck -fn`.

To reproduce the mounted tests, generate `build/tests/symlink-fixture-v1.vhd` with [the Linux fixture generator](tests/make_symlink_fixture.py). In the [Windows guest harness](tests/guest/qemu_symlink_lab.py), `--mode upgrade` exercises an installed `0.71.1.3` package and its permanent read-only letter across a restart. `--mode rw` checks writes through existing links on a separate copy. Both runs take explicit old and new signed SYS hashes. The [Linux verifier](tests/symlink_oracle.py) checks file contents, link inodes and link targets with stock e2fsprogs. After both runs, `--cleanup` releases the generated disks.

## Drive letters

Use the GPT partition GUID printed by `volumes list`. Replace `{PARTITION-GUID}` with the one from the disposable guest disk. Choose one mount command.

```powershell
.\ext4ctl.exe mount --partition-id "{PARTITION-GUID}" --letter L
.\ext4ctl.exe mount --partition-id "{PARTITION-GUID}" --letter L --permanent
.\ext4ctl.exe mount --partition-id "{PARTITION-GUID}" --letter L --read-write --permanent
.\ext4ctl.exe unmount L:
```

Omit `--permanent` for a temporary writable letter. Writable enrollment stores the ext4 UUID, partition GUID and requested mode on Windows. Older enrollments retain read-only access. On an explicitly selected dirty volume the driver checks the supported feature set and journal before exposing files.

Writable admission also requires verified logical and physical sector geometry and partition alignment. For a filesystem with `metadata_csum`, the reported atomic write unit must contain the entire 1 KiB primary superblock. The storage adapter preserves neighboring bytes when it writes a full physical sector. Checksummed volumes on 512n media fail writable admission. A connected device's reported geometry and flush behavior remain part of the durability contract.

For existing filesystems with legacy `gdt_csum` group descriptors, the writer preserves their CRC16 checksums on supported layouts. The native formatter can also create a new journaled filesystem without metadata checksums on an eligible 512n partition. Formatting erases the files on that partition. [Legacy group checksum support](docs/legacy-gdt-csum.md)

A separate research build can open one explicitly identified disposable 512n filesystem and write supported checksummed superblock updates in a single sector. It also preflights a dirty journal without home writes and permits replay only when every effective primary-superblock image fits its strict field and frozen-sector restrictions. It uses noncanonical padding in the mount-path field. The standard package keeps the read-only policy for checksummed 512n volumes. [Checksummed ext4 on 512-byte sectors](docs/checksummed-512n.md)

Each durability barrier drains the Windows storage stack and checks a completion from the device. Fixed ATA/SATA disks use `FLUSH CACHE EXT`. For fixed direct-access SCSI, SAS and USB disks the driver uses a synchronous whole-device `SYNCHRONIZE CACHE(10)` command and validates the returned status and sense data. The mount preflight tests the same command before changing the filesystem. Failure during a transaction stops further writes until recovery. Eligibility depends on the device, its Windows storage stack and the ext4 feature set. [Windows ATA pass-through](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddscsi/ni-ntddscsi-ioctl_ata_pass_through) · [Windows SCSI pass-through](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddscsi/ni-ntddscsi-ioctl_scsi_pass_through)

| Windows storage path | What passed in the guest |
|---|---|
| SATA, reported 512 logical / 4096 physical | Linux-created checksummed ext4, native writes, restart, Linux handoff, injected flush failure |
| SATA, reported 512 logical / 512 physical | Linux-created checksum-free ext4 read/write and crash recovery. Checksummed ext4 stays read-only. |
| USB bulk-only transport, fixed disk | Checksum-free ext4 on the 512-byte path, dismount, disconnect, reconnect, Linux handoff and injected flush failure. The tested USB storage stack did not expose a larger atomic unit. |
| Direct SAS through the SCSI class stack | Checksummed ext4 at 512 logical / 4096 physical, native writes, Linux handoff and injected flush failure |
| NVMe through StorNVMe | Checksum-free ext4 on a fixed, 512-byte logical namespace, native writes, Linux handoff and injected NVMe flush failure. Writable admission requires corroborating geometry. A larger reported physical sector alone does not establish a larger NVMe power-fail atomic write. |

These are emulated storage devices running the Windows storage drivers. UAS remains unverified because the guest UAS controller failed to start before Windows exposed a disk. Devices that report removable media use the read-only path. StorNVMe translates the SCSI cache synchronization request into an NVMe Flush. [Microsoft StorNVMe translation table](https://learn.microsoft.com/en-us/windows-hardware/drivers/storage/stornvme-scsi-translation-support)

The temporary letter is a global DOS link owned by the mounted volume. For a permanent letter the CLI verifies the open volume, asks Windows Mount Manager to assign the letter, and checks the resulting storage unique ID. Mount Manager permits one persistent letter per volume. If it already assigned this partition another letter, the CLI moves the assignment and restores the previous letter if registration fails. A letter occupied by another online volume causes the command to fail. The automatic `Ext4Mount` service re-announces enrolled partitions by GPT partition GUID and ext4 UUID at startup and on disk arrival. Disk numbers identify the current device only during discovery. Unmount locks and flushes the volume before removing its letter and requesting dismount. [Microsoft Mount Manager](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/mountmgr/ni-mountmgr-ioctl_mountmgr_create_point)

## Build and install in a test guest

Use x64 Windows with Python 3.11 or newer, Visual Studio 2022 C++ Build Tools, and Windows SDK 10.0.26100.0. The builder uses the matching installed WDK or downloads the SHA-256-pinned Microsoft WDK NuGet package.

```powershell
python tools/build.py
```

The package is in `build\x64`. A default build produces an unsigned SYS and catalog. To build for a test-signing-enabled x64 guest, pass the thumbprint of an existing code-signing certificate in the build user's personal certificate store. The installer expects the guest to trust the signing chain and permit the test-signed driver. [Microsoft driver test signing](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/test-signing)

Windows SetupAPI reports `0x800B0100` when it cannot find the package signature. Installation stops before starting the services or saving an account mapping. This project currently produces unsigned development builds and test-signed guest packages. A production-signed package is still outstanding.

Windows can load the test-signed package on an x64 test installation with test-signing active and the package's public signing certificate trusted for installation. Secure Boot being off permits enabling test-signing. An administrator can set `bcdedit.exe /set '{current}' testsigning on` in PowerShell, and the change takes effect after a Windows restart. This boot setting also permits other test-signed kernel drivers. [Microsoft test-signing boot option](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/the-testsigning-boot-configuration-option)

```powershell
python tools/build.py --sign-thumbprint THUMBPRINT
```

Copy the package to the disposable guest. In elevated PowerShell choose either installation command.

```powershell
.\Install-Ext4.ps1
# Or install and provision the initial mapping in the same step
.\Install-Ext4.ps1 -MapAccount "EXAMPLE-PC\ExampleUser" -Uid 1000 -Gid 1000
```

Setup installs the INF, starts `Ext2Fsd` and `Ext4Mount`, and applies the optional mapping through the running driver. On subsequent boots the Service Control Manager starts the filesystem driver as a dependency of the automatic arrival service. The package uses the Windows primitive-driver installation model. [Microsoft primitive driver installation](https://learn.microsoft.com/en-us/windows-hardware/drivers/develop/creating-a-primitive-driver)

For an existing ext4-win installation, run the following command in an elevated 64-bit PowerShell **from the new package directory**. The `-Upgrade` option verifies the existing driver and arrival service, checks that the package is newer and signed by the same certificate, and submits the INF to Windows Setup. Restart Windows to load the new filesystem driver. The existing user mappings and permanent drive letters carry over.

```powershell
.\Install-Ext4.ps1 -Upgrade
```

The Hyper-V integration harness provisions an offline disposable Server 2025 x64 guest. It expects the evaluation ISO at `build\downloads\windows-server-2025-evaluation-en-us.iso` and the generated fixture at `build\tests\ext4-native.vhd`. Build the guest package in PowerShell 7, then run the second command from elevated 64-bit Windows PowerShell after reviewing the evaluation terms.

```powershell
.\tests\guest\New-TestPackage.ps1
.\tests\guest\Invoke-HyperVTest.ps1 -AcceptEvaluationTerms
```

The runner records its VM ID and progress under `build\vm`. It copies the public test certificate into the guest, uses a disposable mapped account and a separate unmapped account, and attaches a copy of the fixture. The reboot test changes the disk enumeration order before checking restoration of the persistent drive letter. [Windows Server evaluation media](https://www.microsoft.com/en-us/evalcenter/download-windows-server-2025)

The same checks run with an unprivileged QEMU process on hosts with Windows Hypervisor Platform enabled. Place the Windows QEMU binaries, dependent DLLs and `share\edk2-*.fd` firmware under `build\vm\qemu`. With the guest package and evaluation ISO prepared, run `python tests/guest/qemu_lab.py --accept-evaluation-terms`. This runner uses an offline guest, a private virtual system disk and a copy of the fixture. It records guest output under `build\vm\standalone`. [QEMU Windows Hypervisor Platform](https://www.qemu.org/docs/master/system/whpx.html)

After the first successful run, use `--run-name NAME` to install the current package in a fresh overlay of the same Windows installation. For a different disk layout, generate another fixed VHD with `tests/make_fixture.py` and pass `--fixture PATH` on the named run. Each run records its guest logs and partition hash.

### Test image cleanup

The large-volume and end-to-end formatting tests delete their private disk images, overlays and answer ISOs after the last Windows and Linux checks. Logs, hashes and verification reports stay in the run directory. Use `--keep-images` only when you need the disks for a specific follow-up. For staged tests that hand a disk to a separate verifier, finish that verification before cleaning the suite.

The Hyper-V harness retires its own stopped guest and removes its recorded output images after the final fixture hash check. Pass `-KeepImages` to retain the guest and media for follow-up. The shared evaluation ISO, source fixture, logs and hashes remain. Busy or unverified media and failed resumed guests stay available for coordinated recovery.

At the end of a test session, run `.\tools\Clear-TestImages.ps1` to preview remaining project images and add `-Apply` to remove them, including the shared QEMU base. Add `-IncludeHyperVMedia` after retiring the disposable Hyper-V guest to include its disks and the Windows evaluation ISO. A later suite needs fresh media and a new base guest.

## Verify

A stock Linux-created **480,102,055,936-byte** GPT ext4 partition was tested on a disposable SATA device reporting 512 logical and 4096 physical bytes per sector. Windows mounted it read/write, reported the full capacity, created, flushed and renamed a file, and restored the permanent drive letter after the disk number changed. Linux then read the exact contents, wrote and synced its own file, and passed `e2fsck -fn`.

The same generated partition has a Linux installation's three ext4 feature masks (`0x3c`, `0x2c2`, `0x46b`). On a second guest run the disk reported 512-byte logical and physical sectors. Windows read the Linux seed file, rejected a write, and restored the read-only letter after an observed disk-number change. All 895 top-level mappings in the disposable overlay remained empty, so every sector still came from the backing disk.

With the guest prepared, run `python tests/guest/qemu_large_volume.py --run-name linux-ssd-test --check-512n` to exercise both sector geometries and release the backing disk after both checks. The default partition is 8 GiB. To reproduce the tested drive capacity, add `--bytes 480102055936`. Windows can temporarily reserve hundreds of gigabytes on the host for this larger run, even with a sparse backing file.

To check the Windows formatter against e2fsprogs at block-group and descriptor-table boundaries, run `python tests/format_layout.py`. Add `--drive-size 480102055936` to exercise the SSD-sized geometry. The suite compares all sparse-super copies and descriptor-table replicas, checks 32-bit root ownership and asks e2fsck to open both the primary and a backup superblock.

The integrated VM package formatted an existing NTFS data partition on both 512n and 512e fixtures. A live open file prevented formatting. Both successful runs preserved the GPT entries and neighboring bytes outside the selected partition except for its authorized type change and dependent checksums. Windows then exercised cached, mapped and direct I/O, Unicode names and directory growth. Linux mounted each result, verified ownership and content, wrote back, and passed strict filesystem checks. The 512n run also cut power after an acknowledged write and verified recovery before returning to Windows.

Run the Windows host suite after a driver build, with e2fsprogs `mke2fs` on PATH. It creates fresh temporary filesystems, links the driver's compiled mount and access-policy objects into the tests, and exercises mapping persistence, update failures, Windows access checks and cache ranges. Kernel registry and Cache Manager calls have host adapters. A separate read harness exercises real Windows cached, mapped and unbuffered reads on workspace files.

```powershell
python tests/check.py
# Optionally validate a previously saved physical-partition header offline
python tests/check.py --report build/offline-superblock.json
```

For the kernel integration check, generate a disposable VHD on a Linux test machine with e2fsprogs 1.47 or newer and util-linux. The generator populates UID 1000 and GID 1000 test files, checks the filesystem using `e2fsck -fn`, and wraps it in a GPT Linux-data partition.

```bash
python3 tests/make_fixture.py fixture.vhd
```

In the Windows guest, attach the fixture, run `ext4ctl volumes list`, and select its partition GUID with `ext4ctl mount`. With the fixture available at `R:\`, run `python tests/read_fixture.py R:\ --role mapped` from the ordinary mapped account. Repeat from an unmapped account with `--role unmapped` and an elevated shell with `--role admin`. Test a permanent letter over a reboot and a detach/reattach with changed disk numbering.

On Windows Server 2025 x64 the native driver read the Linux-created fixture through buffered handles, memory-mapped hard links and aligned unbuffered handles. The guest verified private and group file access for a mapped user, denial for an unmapped user, and access to a mode-0700 directory owned by root for LocalSystem. An interactive administrator with a verified UAC-limited token used the same mapped UID/GID as the ordinary account. An open file prevented dismount. Mount Manager moved the permanent letter from `S:` to `R:`, then restored `R:` after a cold boot moved the partition from Disk 1 to Disk 2. The 64 MiB ext4 partition's SHA-256 matched the input after dismount.

The same mount, permissions, reboot and hash checks passed on Linux-created 1 KiB, 2 KiB and 4 KiB block layouts. The 2 KiB layout had both `metadata_csum_seed` and an empty `orphan_file`. Each guest also confirmed that Windows rejected a write handle to an existing file and creation of a new file. On Hyper-V, the 4 KiB SCSI fixture stayed offline for 20 seconds after the arrival service started. Bringing it online restored the enrolled letter without another mount command.

For the journal test, share the generated fixture and a new work directory between the reference Linux tools and Windows. Each step reads the output of the preceding step.

```text
Linux     python3 tests/journal_replay.py prepare build/tests/replay --fixture build/tests/ext4-native.vhd
Windows   python tests/journal_replay.py commit build/tests/replay
Linux     python3 tests/journal_replay.py verify build/tests/replay
Linux     sudo unshare --mount --propagation private python3 tests/journal_replay.py verify-kernel build/tests/replay
```

For the create test Linux supplies reference metadata. For an append within an allocated block, Windows generates the data and the inode after-image with the driver's own encoder. The Windows coordinator emits both transactions. The Linux kernel mounted all 66 crash and clean-close snapshots, checked the expected namespace, bytes, owner, mode and hard-link identity, then wrote, synced and unmounted. The crash cases include partial 512-byte-sector persistence before commit and during checkpoint. Clean-close images must also pass e2fsck before either recovery path touches them. A separate e2fsprogs replay used another copy of each snapshot. Both paths passed read-only consistency checks. The mounted-driver checks below exercise ordinary Windows writes with actual fault injection. Physical-device throughput remains unmeasured. [Cache, permissions and journal design](docs/cache-and-permissions.md)

### Mounted Windows writes and fault injection

The native workload enters through ordinary Windows file APIs. The guest runner installs the signed package into a fresh offline overlay and attaches a fixture copy. For a basic allocation and truncation run, use the commands below. Run the Linux step in a disposable Linux environment with permission to mount loop images.

```text
Windows  python tests/guest/qemu_write_lab.py --run-name allocation-check --allocation --truncate
Linux    sudo unshare --mount --propagation private python3 tests/native_rw.py linux build/vm/standalone/write-runs/allocation-check/fixture.vhd --allocation --truncate
```

The runner also accepts `--rename`, `--directory`, `--reserve`, `--unlink`, `--directory-growth`, `--unicode`, `--case-collisions`, `--mapped` and `--permanent`. Repeat the selected file-workload flags in the Linux verification command. The permanent-mount check changes disk enumeration before checking automatic writable restoration. `--power-cut` stops the guest after acknowledged file flushes and verifies dirty mount recovery on a cold boot. `tests/guest/qemu_permission_lab.py` exercises mapped, unmapped and elevated callers.

The live fault harness pauses QEMU on a selected storage-write error while the filesystem driver is mounted. Eight captures cover the dirty-superblock write, journal start, ordered data, descriptor, payload, commit, inode checkpoint and namespace checkpoint. Each passed both stock Linux kernel mount/write/unmount and independent e2fsprogs replay on separate copies. The namespace checkpoint capture recovered a file that Windows had committed before its directory home block was written.

```text
Windows  python tests/guest/qemu_active_journal.py --run-name namespace-cut --case checkpoint-root
Linux    sudo unshare --mount --propagation private python3 tests/verify_native_faults.py build/vm/standalone/active-journal-runs/namespace-cut
Windows  python tests/guest/qemu_replay_fault.py --run-name replay-cut --case partial-home
```

The earlier mounted-driver trace passed 105 whole-transfer Linux checks. A 512-byte persistence model generated 786 additional torn-write cases. Of these, 776 passed and ten failed because the primary superblock's fields and its checksum reached storage separately. Linux rejected the primary superblock before journal replay. The driver now checks atomic geometry before its first write, including before replay. Both a clean and a dirty checksummed 512n partition retained their original hashes after writable admission failed. The clean fixture remained readable through a drive letter.

On the corrected 512e path, the block recorder captured 104 aligned 4 KiB writes and 27 flushes from the mounted Windows driver. Reapplying every write reproduced the guest partition byte for byte. Stock Linux passed all 476 reconstructed cases, including 105 initial and whole-transfer states and 371 additional cases where writes since the preceding flush reached storage out of order. The checker enumerates every subset for small groups and tests selected subsets for larger groups. It verifies committed contents, namespace, owner and mode, writes another file, syncs, unmounts and runs `e2fsck -fn` on a fresh copy for each case. The model assumes the reported 4 KiB unit is atomic and the device honors completed flushes. Physical power cuts and throughput remain unmeasured. [Windows physical-sector atomicity](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntddk/ns-ntddk-_file_fs_sector_size_information)

A second Linux-created fixture used JBD2 v3 journal checksums. Windows started at journal sequence 4 and emitted five transactions. The verifier checked the CRC32C of each native commit and Linux passed the same 476 recovery cases. To create that input, run `tests/make_checksum_fixture.py SOURCE.vhd TARGET.vhd` inside a private Linux mount namespace. Pass the new VHD to the Windows recorder with `--fixture`.

```text
Windows  python tests/guest/qemu_write_trace.py --run-name mounted-check
Linux    sudo unshare --mount --propagation private python3 tests/check_write_trace.py build/vm/standalone/write-traces/mounted-check --atomic-bytes 4096 --reorder
Windows  python tests/guest/qemu_atomic_refusal.py --run-name clean-512n
Windows  python tests/guest/qemu_atomic_refusal.py --run-name dirty-512n --crash build/tests/linux-rename/crash.raw
```

A separate mapped-write test holds both file handles and both shared mappings open. After the writer flushes the view and file and signals success on the guest serial port, the host stops the virtual CPUs and terminates the VM. Linux mounted the resulting dirty disk, read the six acknowledged bytes with UID 2000, GID 1000 and mode 0640 intact, and passed the write, sync, unmount and filesystem checks.

A separate test returns persistent device flush errors after the volume opens. With the earlier implementation, QEMU counted nine failed flushes while Windows acknowledged the write and subsequent file flush. The corrected ATA barrier surfaced the error on the first write, returned zero bytes, and fenced later writes and flushes. Both stock Linux and e2fsprogs recovered the original file. The test switches QEMU's built-in flush-error filter into the existing virtual disk path after a successful initial file flush. [Microsoft StorAHCI flush completion](https://github.com/microsoft/Windows-driver-samples/blob/main/storage/miniports/storahci/src/common.c#L2485-L2526)

```text
Windows  python tests/guest/qemu_app_fault.py --run-name failed-barrier --inject journal-flush
Linux    sudo unshare --mount --propagation private python3 tests/verify_native_app_fault.py build/vm/standalone/application-fault-runs/failed-barrier
```

The namespace workload creates a directory and file, writes the file, renames it, removes it and removes the empty directory. Linux recovered the expected names, contents, link counts and permissions at all 92 initial and whole-transfer states from those six native transactions. Another guest cold-mounted the Windows checkpoint capture in which the new file was still absent from the directory home block. It recovered the name, appended and flushed through a normal file handle, and verified the append across another Windows boot. Stock Linux then accepted the clean volume. A 2 KiB filesystem with `metadata_csum_seed` and an empty `orphan_file` passed 160 whole-transfer cases. All 159 storage writes preserved the neighboring 2 KiB half of the 4 KiB physical sector.

Windows recovered at four interruption points while replaying a Linux-written journal. The tests cut power before the first home write, after four home writes, before journal retirement and after retirement while the ext4 recovery flag was still set. The partial-home and final-superblock cases were also repeated with the corrected driver on both sides of the interruption. The interrupted ext4 disk carried everything needed to recover in a fresh Windows system overlay. Both the cold Windows retry and independent stock Linux recovery preserved the committed Linux rename and ownership.

### Linux-written journals

The capture utility runs Linux ext4 on a private device-mapper device backed by a disposable fixture copy. It stops block I/O while the filesystem is mounted and replaces the target with an error device. It preserves the pre-disconnect bytes for Windows and a separate Linux reference replay. Run the capture once per scenario, using a fresh output directory.

```text
Linux    sudo unshare --mount --propagation private python3 tests/linux_crash.py build/tests/replay/base.raw build/tests/linux-create create
Windows  python tests/reverse_replay.py replay build/tests/linux-create
Linux    sudo unshare --mount --propagation private python3 tests/reverse_replay.py compare --kernel build/tests/linux-create
```

The capture workload accepts `create`, `rename`, `revoke`, `wrap`, `sequence-rollover`, `multi-descriptor`, `orphan` and `legacy-orphan`. The `--data-mode` option selects Linux ordered, journal or writeback mode. To generate another layout, use `tests/make_fixture.py OUTPUT --partition-only --block-size 2048 --checksum-seed`. Use a 1 KiB block fixture and `--data-mode journal` for `multi-descriptor`. The rollover case seeds an empty journal's counter before Linux mounts it. Linux itself commits transactions on both sides of zero.

The Windows image harness runs the driver's compiled JBD2 scanner with memory-backed I/O and a test revoke table. Ten recoveries matched independent Linux replay across three block sizes. They include 24 exercised revokes, ring wrap, transaction ID rollover, a multi-descriptor transaction, escaped journaled file data and writeback-mode rename. The comparison covers file contents, allocation counters, feature flags, journal state and all home blocks except the primary superblock, which is checked field by field. Stock Linux mounted, wrote to and cleanly unmounted copies of all ten.

Nine cases closed with an empty journal. The checksum-seeded 2 KiB case retains its dirty journal on the private replay image. Nineteen cuts during replay or journal retirement produced byte-identical final volumes upon retry. Linux open-unlink captures exercised refusal with an active orphan file and with a legacy orphan head carried in the journal. Seven unsupported or damaged JBD2 header variants were refused before replay I/O. Bad descriptor, payload, revoke and commit checksums prevented clean close, including at transaction ID zero. A separate Windows kernel guest recovered a supported Linux-written rename journal, appended through an ordinary file handle, rebooted and completed the Linux handoff. Active orphan cleanup remains unsupported.

### Format coverage

Generate real layouts from a Linux e2fsprogs installation, then run their headers through the compiled Windows mount policy.

```text
Linux    python3 tests/features.py generate build/tests/feature-profiles.json
Windows  python tests/features.py verify build/tests/feature-profiles.json
```

The suite covers 25 layouts on 512-byte and 4 KiB sectors and 11 injected feature/state cases. It includes ext2 and ext3, 32-bit and 64-bit ext4 block addresses, 1–64 KiB blocks, 128-, 256- and 512-byte inodes, unjournaled filesystems, old group checksums, explicit checksum seeds, orphan files, fast commits, quotas, large directories, inline data, external attribute inodes, metablock groups, encryption, case folding, verity, bigalloc and multiple-mount protection. Cases for an external journal, an unknown checksum algorithm and recorded filesystem errors exercise refusal. The format gate evaluates the compatible, incompatible and read-only-compatible masks independently. An unknown incompatible bit rejects the mount. Unknown compatible or read-only-compatible features cap access at read-only. A writable mount also checks the actual device geometry, the journal format, and the active orphan state. [Linux ext4 superblock feature masks](https://docs.kernel.org/filesystems/ext4/super.html)

## Source

The driver is derived from Bo Brantén's Ext4Fsd at commit `da27068c3e22f605caa5e7e52fb3535ae37031d0`. It retains the upstream service and SYS name `Ext2Fsd`. Original notices are in the source files. The driver and additions are distributed under GPL v2. [Upstream source](https://github.com/bobranten/Ext4Fsd/tree/da27068c3e22f605caa5e7e52fb3535ae37031d0) · [License](Ext4Fsd/COPYRIGHT.TXT)
