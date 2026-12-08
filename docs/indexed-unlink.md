# Bounded indexed directory creation and unlink

Native regular-file creation can insert into an existing Linux htree leaf without changing the index. The driver validates the entire supported directory, computes the Linux name hash using the superblock seed and signedness, and selects the canonical routed leaf. That leaf must contain a free directory record or enough slack after an occupied record for the new UTF-8 name. The transaction updates the leaf and its checksum, allocates and encodes the new inode, updates allocation bitmaps and group/superblock counters, and updates the parent inode through the existing JBD2 coordinator. Root entries, hash boundaries, extents and directory size remain unchanged. The parent's enumeration version advances only after durable commit and cache publication follows the transaction.

Both insertion and unlink accept a depth-zero htree with at most 128 directory blocks, an initialized inline extent map with at most four extents, and the exact `EXTENTS_FL | INDEX_FL` directory flags. They validate root format/count/limit/checksum, ordered hash boundaries, unique and complete leaf mappings, leaf checksums and record lengths. Insertion additionally verifies every occupied name's hash range and checks the whole directory for UTF-8 case-folded name collisions. Parent write/search permission and the existing inode, ACL/xattr and namespace restrictions still apply.

Insertion supports root hash versions 0–2 (legacy, half-MD4 and TEA), including unsigned hashing selected by the superblock flag. Conflicting signedness flags and unknown versions refuse. If signedness is unspecified, a non-ASCII new or existing name refuses rather than guessing its Linux hash. Stored unsigned root versions 3–5 remain outside the reader and insertion path; unlink can retain those hash records without rewriting them, but that does not make them readable through the inherited enumeration engine.

| Boundary | Result before inode allocation or transaction start |
|---|---|
| Canonical routed leaf has no suitable record, even if another leaf has room | `STATUS_NOT_SUPPORTED`; no split, redistribution or fallback leaf. |
| Internal dx nodes, external extent trees, unsupported flags, ACL/xattr metadata or indexed directory creation | Refusal; no index flag is cleared. |
| Invalid checksums, directory records, hash ranges or duplicate physical leaf mappings | `STATUS_DISK_CORRUPT_ERROR`. |
| Existing exact or case-folded name collision | `STATUS_OBJECT_NAME_COLLISION`. |

Leaf splitting, directory growth, rebalance, indexed rename and indexed directory removal remain unsupported. Resource or I/O errors during the subsequent journal transaction follow the common transaction failure and write-fencing rules; a failed I/O does not promise an unchanged disk. [Transaction ordering and cache publication](cache-and-permissions.md)

Ordinary mapped callers supply their numeric UID and primary GID to creation, and the new regular inode has mode `0644` and one link. A setgid parent supplies its group instead. Elevated administrators and LocalSystem create as root; applications run normally use the configured SID-to-UID/GID mapping. Linux reads the standard inode ownership and mode directly and needs no Windows mapping database.

## Insertion verification

`tests/indexed_create.py` executes the production namespace transaction, metadata batching and JBD2 code through memory-backed Windows host adapters, then gives the resulting filesystems to stock Linux. Five Linux-created profiles cover 4 KiB half-MD4 with metadata checksums, 1 KiB TEA with checksum seeds, checksum-free legacy hashing, superblock-selected unsigned hashing, and legacy group-descriptor checksums.

The `linux-create-v4` run completed 15 real creates across those profiles, including Unicode names. Linux performed 3,530 exact indexed lookups, checked UID/GID `1000:1000`, mode `0644` and link count one on every new file, wrote another file, and passed all ten strict `e2fsck -fn` checks before and after the Linux mount. The adapter also covered free records, exact slack and collision-continuation boundaries, and 53 refusal cases. Refusals checked byte preservation and absence of transaction/allocation activity. These results exercise host adapters; the separate mounted-driver result follows below. Crash-injection coverage for indexed insertion remains pending.

```text
Windows  python tests/indexed_create.py suite build/indexed-create-check/RUN-NAME
```

The suite requires the Windows build toolchain and its Linux e2fsprogs/mount environment. Reports remain under the selected new run directory; the suite removes its run-owned generated images after the final check, including failures. The completed evidence is in `build/indexed-create-check/linux-create-v4/{host-results,linux-results,image-cleanup}.json`.

## Mounted Windows insertion

The standard `0.71.1.5` driver passed the `indexed-create-native-v3` two-boot Windows Server 2025 test on a Linux-created, checksummed 4 KiB filesystem. The disposable device reported 512-byte logical and 4096-byte physical sectors. Both boots verified the installed SYS SHA-256 as `4b83bfcf46f2f893e81eb10501ee09320b533552be2d26919e314c67f0010f84`.

Ordinary Windows file handles created three indexed files, wrote and synced their payloads, and read them back. Enumeration restarted on an already-open directory handle saw the new names. Windows cleanly dismounted, cold-started and read the files again. The htree root remained byte-identical, and GPT, surrounding bytes and the VHD footer were preserved. This workload ran as SYSTEM/root: Linux verified UID/GID `0:0`, mode `0644` and one link on the new files. It does not establish mapped-user token coverage for indexed creation.

Direct Win32 probes rejected a folded-name collision with error 80 and indexed directory creation with error 50. On both Windows boots, a separate inline-default-ACL directory still permitted reads and enumeration while regular-file and directory creation each returned exact Win32 error 50. Stock Linux verified that the default ACL and existing data were unchanged, no access ACL was present, and neither refused name existed.

The independent Linux oracle checked all 706 indexed names and their contents, wrote another file, and passed strict `e2fsck -fn` before mounting and after unmounting. This is clean-dismount and cold-remount evidence for the stated profile; it adds no indexed leaf-splitting, deeper-tree or crash-injection coverage.

The checked-in [guest runner](../tests/guest/qemu_indexed_create.py) and [fixture, workload and Linux oracle](../tests/indexed_create.py) reproduce the test. The completed run's `native-indexed-create-result.json`, `default-acl-native-results.json`, `linux-results.json` and `image-cleanup.json` are under `build/vm/standalone/indexed-create-runs/indexed-create-native-v3`. All five run-owned images and the consumed source VHD were removed after their final checks; small logs and reports remain.

## Existing unlink path

Native unlink can remove an existing single-link regular file from a Linux htree-indexed directory. The operation retains `INDEX_FL`, the dx root, all hash boundaries and leaf mappings. It clears the selected real leaf entry, regenerates its ext4 checksum and submits that after-image with the victim's inode/block allocation changes and parent inode through the existing JBD2 transaction coordinator. An empty leaf remains a valid indexed leaf; unlink does not need to collapse the index.

Unlink also checks the target's name, inode number and regular-file type. Parent permission, sticky-bit, ACL and victim-link restrictions still apply. The private metadata batch is limited to 128 distinct blocks; an operation that exceeds that bound refuses before commit.

The host test builds Linux fixtures using the ext4 kernel and `e2fsck -D`: 4 KiB blocks with metadata checksums, 1 KiB blocks with a checksum seed, and 4 KiB blocks without metadata checksums. Its memory-only native adapter calls the production indexed lookup and checksum routines. It removes one of two hardlinks and encodes the surviving inode link count to let stock e2fsck check the leaf update independently of allocation. This host test does not execute the kernel unlink transaction. It also checks refusal without mutation for unsupported tree depth/hash version, zero root entry count, invalid leaf record length and a mismatched victim inode.

Run the Linux steps in an isolated mount namespace on disposable images. The generated images and native test objects live under `build/indexed-check`.

```text
Linux    sudo unshare --mount --propagation private python3 tests/indexed_unlink.py build
Windows  python tests/indexed_unlink.py host
Linux    sudo unshare --mount --propagation private python3 tests/indexed_unlink.py verify
```

The ordinary Windows guest test exercises actual single-link deletion, allocation release, journal commit and clean dismount on a private copy of the Linux fixture. It checks all 701 surviving names and neighboring file bytes. The host checks that the dx root remains byte-identical. Pass a frozen signed driver package to pin the tested code:

```text
Windows  python tests/guest/qemu_indexed_unlink.py --run-name indexed-check --package PATH --driver-sha256 HASH
Linux    sudo unshare --mount --propagation private python3 tests/indexed_unlink.py verify build/vm/standalone/indexed-runs/indexed-check/fixture.vhd
```

The runner discards disposable OS and media images after guest exit and keeps a successful fixture for the Linux handoff. The verifier then removes only a matching, registered run-owned capture. Use `--keep-images` to retain diagnostic images. Exported inputs and logs remain. [Test image lifecycle](test-images.md)

The final Linux oracle requires e2fsck to pass before mounting, verifies the retained index flag, looks up and enumerates every surviving entry, inserts a new entry using stock Linux, unmounts and runs e2fsck again. JSON reports accompany the private images. This case does not claim htree splitting or crash-injection coverage for the new unlink entry point.

Directory enumeration never clears `INDEX_FL` in the shared inode when the htree reader reports an unsupported or malformed index. That error fails the read. The linear fallback remains available only for the reader's one-block nonindexed hash-scan optimization. The native refusal case uses a private copy with an unsupported hash code, requires enumeration and subsequent creation to fail, and compares the directory's entire extent data and containing inode-table block with the input after clean dismount:

```text
Windows  python tests/indexed_unlink.py prepare-refusal
Windows  python tests/guest/qemu_indexed_unlink.py --run-name indexed-refusal --package PATH --driver-sha256 HASH --refusal
```

This input is intentionally unsupported, so the refusal test uses byte preservation and application errors as its oracle; it does not claim that the altered fixture passes fsck. Legacy indexed insertion is bypassed by native transactional create and remains outside this supported writer.

Both native cases passed with signed candidate `native-rw-format-rc2`, SYS SHA-256 `52d80c957eb41fa9c4ab24bc679b0d9111d58687177007bd9a996093644480f1`. The successful unlink result passed strict Linux e2fsck before mounting, lookup/enumeration of all 701 surviving names, Linux indexed insertion, and e2fsck after unmount. The refusal case returned Windows error 1393 for enumeration and 50 for `CREATE_NEW`; every nonjournal home block and the superblock free counts were unchanged. Captures and JSON reports are under `build/vm/standalone/indexed-runs/indexed-rc2-live` and `indexed-refuse-rc2-win32`.
