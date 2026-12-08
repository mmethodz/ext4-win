# Indexed directory unlink

Native unlink can remove an existing single-link regular file from a Linux htree-indexed directory. The operation retains `INDEX_FL`, the dx root, all hash boundaries and leaf mappings. It clears the selected real leaf entry, regenerates its ext4 checksum and submits that after-image with the victim's inode/block allocation changes and parent inode through the existing JBD2 transaction coordinator. An empty leaf remains a valid indexed leaf; unlink does not need to collapse the index.

This path accepts a depth-zero htree with at most 128 directory blocks, an initialized inline extent map with at most four extents, and the exact `EXTENTS_FL | INDEX_FL` directory flags. It checks root format/count/limit/checksum, ordered hash boundaries, unique and complete leaf mappings, every leaf's checksum and record lengths, and the target's name, inode number and regular-file type. Parent permission, sticky-bit, ACL and victim-link restrictions still apply. The private metadata batch is limited to 128 distinct blocks; an operation that exceeds that bound refuses before commit.

Indexed create, leaf splitting, rebalance, rename and directory removal remain unsupported. Trees with internal dx nodes, directories with external extent trees, directories with ACL/xattr metadata and other unsupported flags also refuse. The mount remains useful for reads on supported ext4 volumes. No index flag is cleared as a fallback.

The inherited indexed enumeration engine accepts stored hash versions 0–2. Stored unsigned versions 3–5 currently fail indexed enumeration rather than taking the old flag-clearing fallback. Extending those read layouts requires separate compatibility tests. The unlink validator can retain structurally supported hash records through version 5 without rewriting them; this does not imply enumeration support for those versions.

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
