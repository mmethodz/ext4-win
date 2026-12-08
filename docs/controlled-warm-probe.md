# Controlled warm file, folder and CPU probes

Run `tests/native_warm_probe.py` only in the disposable `EXT4LAB` guest, as the same mapped, non-elevated caller for each package. The checker verifies that token and machine identity. It uses the preseeded Linux fixture through a fresh read-only R: mount; it never creates files on R: or changes cache controls.

```powershell
python native_warm_probe.py --ext4-root R:\private\bench --manifest C:\Ext4Lab\bench-paths.json --ntfs-root C:\Ext4Lab\warm-control --report C:\Ext4Lab\warm-probe.json --count 200 --pairs 4 --seed 7 --tag candidate
```

Stage `native_warm_probe.py`, `native_smallfile_bench.py` and `native_tree_size.py` together. The checker explicitly adds its sibling directory to `sys.path`, including with embedded Python's isolated runtime. The control directory must be new, below `C:\Ext4Lab`, and writable by the limited process. The manifest and report must be on C: and outside the control directory. C: must report NTFS.

The ordered phases are:

1. Fixed CPU-only reference work, followed by the first timed ext4 folder-size traversal. No selected-tree resolve/stat/open occurs beforehand in this checker. Volume-management checks performed by the runner remain separate.
2. Generate the same 512 file paths and bytes on NTFS, using the existing fixture generator, and require matching content manifests. Its first folder-size traversal follows generation and is explicitly not a matched cold-cache control.
3. Warm both roots by fully reading and hashing the same 200 distinct selected paths.
4. Run four or more paired file batches. Root order alternates ext4→NTFS and NTFS→ext4. Fixed Python arithmetic and repeated SHA-256 work bracket each pair.
5. After file timings, run two alternating whole-folder warm repeats, then enumerate the first 32-file ext4 directory twice to exercise the inode loader. The runner can inspect driver counters before/after, outside these timings.

Each file operation is ordinary buffered open/read-to-EOF/SHA-256/close. Every selected digest must match the reference manifest; failures stop the comparison. The checker deletes only its successfully generated NTFS control directory after the last dependent operation. It retains the report and external control manifest. The runner owns guest/image cleanup.

| Report key | Meaning and units |
|---|---|
| `first_ext4_tree.result.elapsed_ms` | Initial selected ext4 folder traversal, ms. |
| `first_ntfs_tree_after_generation.result.elapsed_ms` | NTFS traversal after generating its files, ms. |
| `paired_repeats[i].batches.ext4` / `.ntfs` | Matched file batch, with counts, actual bytes/digest-set hash and latency distributions. |
| `...wall_mean_ms_per_attempted_file` | Whole-batch wall time divided by files, ms/file, including bookkeeping. |
| `...success_latency_us` / `...successful_stage_latency_us` | Successful full operation and open/read/close distributions, µs. |
| `...outer_timer.wall_ms` | QPC wall time around the complete batch, including aggregation, ms. |
| `...outer_timer.process_cpu_ms` / `.thread_cpu_ms` | Windows-reported process/current-thread CPU, ms; short intervals may be quantized. |
| `...outer_timer.system_wall_ms` / `.uptime_wall_ms` | System wall and coarse `GetTickCount64` reference intervals, ms. |
| `paired_repeats[i].cpu_before` / `.cpu_after` | Fixed `.python` and `.hash` CPU controls, with the same timers and deterministic result/work counts. |
| `warm_tree_repeats[i].trees.ext4` / `.ntfs` | Warm whole-folder result and outer timers. |
| `post_timing_inode_loader_probe` | Two 32-file directory enumerations, separate from performance comparisons. |

Raw timer snapshots and clock implementations/resolutions are retained. The CPU spread warning is descriptive; its 25% threshold is not a significance test. No report asserts a performance gain.

Compare final reports with:

```powershell
python tests/compare_warm_probe.py --baseline rc4-report.json --candidate candidate-report.json --report comparison.json
```

The comparator checks manifest, recomputed path selection, actual content-digest-set and all three script hashes; complete successful counts; alternating order; and identical CPU work/results. It shows absolute per-root ms/file, per-stage p50, thread CPU, initial/warm folder times and CPU controls before derived ratios. Similar inflation of NTFS or CPU-only work is evidence against attributing an absolute change solely to the ext4 driver. Hardware/VM configuration, package hashes, host load and unchanged fixture bytes require the runner's separate evidence. Neither first nor repeat certifies a cold physical-device cache.
