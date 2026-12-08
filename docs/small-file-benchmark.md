# Read-only Windows small-file benchmark

`tests/native_smallfile_bench.py` measures ordinary buffered Windows file calls against a caller-supplied fixture. `run` does not generate, modify, mount or dismount that fixture. It does not reset caches, change driver settings or require administrator access.

For a prepared fixture and a precomputed path manifest:

```powershell
python native_smallfile_bench.py run R:\private\bench --manifest C:\Ext4Lab\bench-paths.json --count 200 --passes 3 --workload read-all-hash --seed 7 --require-non-elevated --report C:\Ext4Lab\bench.json --tag baseline
```

`--count` is an alias for `--samples`. Each pass selects the same 200 distinct paths, in the same seeded order. The JSON includes that list and its SHA-256, so two driver runs can confirm identical selections. A manifest can be a JSON list of relative paths or an object containing `paths` and an optional `sha256` mapping from paths to expected full-file digests. Supplying a manifest avoids enumerating or checking every selected file before timing. Without one, the script enumerates files before timing and explicitly reports that setup may warm metadata. A generated `bench-paths.json` in the fixture root is recognized automatically.

| Workload | Timed operation |
|---|---|
| `open` | `CreateFileW` with read access, followed by `CloseHandle`. |
| `read4k` | Open, one buffered 4096-byte `ReadFile`, close. Short reads are counted separately. |
| `read-all` | Open, buffered 64 KiB reads through zero-byte EOF, close. |
| `read-all-hash` | Open, full reads through EOF, SHA-256 of exactly the bytes read, close. Hash creation, update and finalization are timed. |
| `both` | Separate open-only and 4 KiB batches; `--order open-first` is the default, with `read-first` available. |

Successful operation distributions include p50, p95, p99, minimum, mean and maximum in microseconds, using nearest-rank percentiles. Open/read/close stage distributions are also included; the read stage includes hashing in hash mode. Failures are excluded from success percentiles and retained in all-attempt timing, with exact attempt/success/failure counts and error events grouped by stage and Win32 code. Error examples are bounded without truncating the counters.

`wall_mean_ms_per_attempted_file` is whole-batch elapsed time divided by attempted files, including path construction, digest comparisons and sample bookkeeping. This is the end-to-end average to inspect alongside a statement such as “200 open/read/hash/close operations averaged 7.4 ms per file.” Expected digest comparisons happen after each operation's timer stops; the full batch wall mean includes them. Any operation or digest failure makes the command return nonzero.

“First” means the first measured pass in that process. “Repeat” means a later measured pass. Neither certifies a cold or warm device cache. Earlier workloads can warm later ones; a guest reboot, host caching, different file contents, permission roles, antivirus, Python/ctypes overhead and storage topology all affect attribution. Compare identical fixture bytes, selected-path hashes, content-digest-set hashes, caller role, package hashes and workload ordering. The benchmark cannot by itself assign elapsed time to physical storage versus filesystem metadata or caching.

To prepare a small disposable fixture, use a **new** directory under the checkout's `build` directory or the identified disposable `EXT4LAB` guest:

```powershell
python native_smallfile_bench.py prepare R:\private\bench --files 512 --fanout 32 --bytes 4096 --manifest C:\Ext4Lab\bench-paths.json
```

The generator never overwrites an existing fixture or manifest. Its defaults create 512 regular files with 2 MiB of data and known SHA-256 values; it caps generation at 32 MiB. In guest comparisons, create the fixture first, close the writer and use the same bytes and read mode for each package. `--require-non-elevated` verifies the actual Windows token, and the report records the result. Store reports outside the fixture; `run` rejects report paths inside it. Remove generated test storage after its last dependent check, retaining the small reports and manifests.

## Recursive folder properties

`tests/native_tree_size.py` opens one handle per directory and sums the logical and allocated byte counts Windows returns in each enumeration buffer. This exercises the driver path used for listing sizes without opening each regular file. It counts every normal filename, including each name of a hard-linked file, skips reparse points, and reports enumeration failures. The elapsed time includes Python processing. Explorer itself may make additional shell and attribute requests. [Windows directory information](https://learn.microsoft.com/en-us/windows/win32/api/winbase/ns-winbase-file_full_dir_info)

```powershell
python tests/native_tree_size.py R:\private\bench --expected-files 512 --expected-bytes 2097152 --passes 3
```

For a directory on an existing read-only mount, supply its path and omit the expected totals. The command prints file and folder counts, logical bytes, allocated bytes, and elapsed milliseconds for each pass. It works with both driver versions.

```powershell
python .\tests\native_tree_size.py 'L:\path\to\build-tree' --passes 3
```

The initial exploratory guest run walked the directory after hashing 200 files. In the controlled comparison, each driver gets a fresh read-only mount and the directory walk runs before the first file hash. Subsequent walks measure the same directory tree again. [Workload order and timing fields](controlled-warm-probe.md)

The compiled directory-query regression returned the same 600 names from four 4 KiB directory-block fetches. The previous loop fetched one record per entry and made 600 calls. The test also checks six Windows directory information classes, partial output buffers, resume positions, inode read failures and invalid checksums. These counts describe filesystem calls. Cache Manager can satisfy a call without issuing physical I/O.

For exact-name opens in supported indexed directories, a separate test used four Linux-created directories containing 2,004 to 5,004 names. The driver fetched the index root and selected leaf for each of 276 exact names. A folded-name miss still goes through the ambiguity check. Recursive folder-size queries also use ext4's allocated block count when reporting the space charged to a regular file. [Allocation reporting](allocation-reporting.md)

## Mounted Windows comparison

The test ran on a Linux-created ext4 tree with 512 regular files in 16 subdirectories. Each file contained 4 KiB. Windows mounted a byte-identical copy read-only for each package. A non-elevated caller mapped to UID/GID 1000 enumerated the tree, warmed the selected files, then timed four batches of 200 buffered opens, reads, SHA-256 checks and closes. Each full traversal reported 2,097,152 logical bytes and 2,097,152 allocated bytes.

The completed candidate run recorded 247 verified inode-cache hits and 1,163 misses. Its per-volume cache used 69,712 bytes. An independent check kept the same non-elevated process alive across a mapping change. Eight new opens of the private file succeeded, all eight after unmapping returned `ERROR_ACCESS_DENIED`, and all eight after remapping succeeded.

| Windows Server 2025 guest measurement | RC4 | 0.71.1.3 |
|---|---:|---:|
| First ext4 folder walk after mount | 86.70 ms | 81.08 ms |
| Two repeated ext4 folder walks, in order | 5.08 / 4.83 ms | 13.93 / 3.80 ms |
| Warm ext4 open/read/hash/close, median of four batch means | 0.167 ms/file | 0.188 ms/file |
| Same warm operation on NTFS in the same process | 0.201 ms/file | 0.176 ms/file |

The completed pair did not establish an end-to-end speedup. One candidate ext4 batch took 1.252 ms/file, and a fixed CPU-only hash control around that pair also took over six times its usual time. In an earlier run of the identical candidate, the first folder walk took 2.71 seconds. That run completed its timed operations but stopped later in a permission-test helper. The large timing variation limits how much weight to put on a single first traversal or either warm repeat. The compiled directory and name-lookup tests above measure the reduction in driver work directly. The informal 7.4 ms/file measurement on physical media remains a separate workload.
