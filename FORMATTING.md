# Format ext4 from Windows

`ext4ctl format` creates a standard ext4 filesystem and internal JBD2 journal with native Windows code. Formatting replaces the target filesystem. It does not preserve existing files or convert their ownership or contents.

For a drive that already contains a Linux installation, use `ext4ctl mount` to access that existing filesystem. Formatting is an explicit choice to replace its contents; installing this driver does not require formatting an existing ext4 drive.

For a physical or virtual disk partition, open an elevated PowerShell. Identify the intended partition by its GPT GUID, inspect the plan, and supply that same GUID as the explicit execution confirmation:

```powershell
Get-Partition -DiskNumber N | Select PartitionNumber,Guid,Size,GptType
.\ext4ctl.exe format --partition-id "{PARTITION-GUID}" --label LinuxData --dry-run
.\ext4ctl.exe format --partition-id "{PARTITION-GUID}" --label LinuxData --confirm-partition "{PARTITION-GUID}"
.\ext4ctl.exe mount --partition-id "{PARTITION-GUID}" --letter L --read-write --permanent
```

The disk number is only for discovering the GUID. Format execution resolves that GUID again, checks the opened partition and physical disk against the GPT identity and extent, locks and dismounts the volume, and bounds every filesystem write to its verified partition range. Open files or mappings prevent the lock. The running Windows partition and EFI, MSR, recovery and system-required partition types are protected. Ordinary Linux Data and Microsoft Basic Data GPT partitions are eligible; a Basic Data target changes to Linux Data after the ext4 filesystem is durable, preserving its GUID and extent. Previous drive-letter and startup enrollment records are removed after success. Assign the new filesystem's desired letter with `mount`.

Both on-disk GPT headers and the entry arrays at their declared locations must have valid checksums, agree with each other, and match the opened Windows disk layout. A Basic Data type change additionally requires canonical placement: the primary array begins at LBA 2 and ends at the first usable LBA, and the backup array immediately precedes its header. A valid layout with an additional gap before its first usable LBA is refused for this type change before formatting, because Windows' scoped partition setter corrupted that layout in a disposable guest test. An already-Linux-Data partition needs no type change and can use a valid noncanonical layout. No GPT repair is attempted. After a setter succeeds, the guard requires exactly the authorized target type and dependent checksum changes; every other entry and header byte must be preserved.

Dry-run reads the authoritative physical-disk GPT and geometry and computes the layout. It intentionally sends no lock, dismount, partition mutation or filesystem write, and does not create an image or open the target filesystem volume. Executing a partition format requires `--confirm-partition` on that invocation. There is no force option to bypass the volume lock or geometry checks. [Windows volume locking](https://learn.microsoft.com/en-us/windows/win32/api/winioctl/ni-winioctl-fsctl_lock_volume)

The plan prints the target size, logical and physical sector geometry, filesystem block size, inode and journal counts, and metadata checksum profile. Device geometry comes from Windows; image-only geometry options cannot override it. The formatter verifies a status-bearing device flush before changing a partition, and checks device completion again at durability boundaries. Unsupported or contradictory geometry and unqualified device barriers stop the operation before formatting. [Windows storage geometry](https://learn.microsoft.com/en-us/windows/win32/api/winbase/ns-winbase-file_storage_info)

The qualified fixed NVMe path requires 512-byte logical sectors and creates checksum-free ext4 even if Windows reports 4096-byte physical sectors. That physical report is printed unchanged; it does not establish a sufficiently proven power-fail unit for checksummed metadata on this route. Logical-4K NVMe is refused before formatting.

To create a raw filesystem image, use an ordinary file path. This operation does not require elevation and does not add a partition table:

```powershell
.\ext4ctl.exe format --image .\linux.raw --size 1G --label LinuxData --root-uid 1000 --root-gid 1000
.\ext4ctl.exe format --image .\preview.raw --size 1G --dry-run
```

New images use exclusive `CREATE_NEW` access and sparse allocation where supported. Existing image files require `--overwrite-image`; their size cannot be changed by this command. Sizes use bytes or binary `K`, `M`, `G`, `T` suffixes. A label must fit 16 UTF-8 bytes. Root ownership defaults to UID/GID 0; `--root-uid` and `--root-gid` set it explicitly.

An image's default intended storage profile is 512-byte logical sectors and 4096-byte physical sectors. To create a checksum-free image for a verified 512n destination, specify `--logical-sector 512 --physical-sector 512`. These image profile options describe the intended destination; they do not establish its actual atomicity. A checksummed image does not become suitable for 512n writable mounts merely by copying it there.

If execution fails after writes begin, the command reports that the target may contain an incomplete filesystem. Keep it unmounted and resolve the error before formatting again. The command does not claim that a partially completed format succeeded.
