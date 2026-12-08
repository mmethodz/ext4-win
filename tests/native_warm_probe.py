"""Controlled warm ext4/NTFS and CPU probes, only in the disposable Windows guest."""
import argparse
import ctypes as C
import hashlib
import json
import os
from pathlib import Path
import random
import shutil
import sys
import time

# Embedded Python's isolated ._pth need not include the script directory.
sys.path.insert(0, str(Path(__file__).resolve().parent))
import native_smallfile_bench as bench
import native_tree_size as tree


class Clocks:
    def __init__(self):
        self.uptime = None
        if os.name == 'nt':
            self.uptime = C.WinDLL('kernel32').GetTickCount64
            self.uptime.restype = C.c_uint64; self.uptime.argtypes = []

    def snapshot(self):
        return {'perf_ns': time.perf_counter_ns(), 'process_ns': time.process_time_ns(),
                'thread_ns': time.thread_time_ns(), 'system_ns': time.time_ns(),
                'uptime_ms': self.uptime() if self.uptime else None}

    def timed(self, call):
        before = self.snapshot(); result = call(); after = self.snapshot()
        timing = {name: (after[key] - before[key]) / divisor for name, key, divisor in (
            ('wall_ms', 'perf_ns', 1e6), ('process_cpu_ms', 'process_ns', 1e6),
            ('thread_cpu_ms', 'thread_ns', 1e6), ('system_wall_ms', 'system_ns', 1e6))}
        timing['uptime_wall_ms'] = after['uptime_ms'] - before['uptime_ms'] if self.uptime else None
        timing['before'] = before; timing['after'] = after
        return result, timing


def cpu_probe(clocks, payload, iterations=200000, hash_rounds=128):
    def arithmetic():
        state = 0x12345678
        for _ in range(iterations): state = (state * 1664525 + 1013904223) & 0xffffffff
        return state
    def hashes():
        digest = None
        for _ in range(hash_rounds): digest = hashlib.sha256(payload).hexdigest()
        return digest
    integer_result, integer_timing = clocks.timed(arithmetic)
    digest, hash_timing = clocks.timed(hashes)
    return {'python_iterations': iterations, 'python_result': integer_result, 'python': integer_timing,
            'hash_rounds': hash_rounds, 'hash_bytes_per_round': len(payload), 'hash_result': digest,
            'hash': hash_timing}


def checked_batch(backend, root, paths, number, expected, clocks):
    result, timing = clocks.timed(lambda: bench.batch(backend, root, paths, 'read-all-hash', number, 25, expected))
    if result['failed_samples'] or result['successes'] != len(paths) or result['digests_verified_after_operation_timer'] != len(paths):
        raise ValueError('A matched warm batch failed: ' + json.dumps(result))
    result['outer_timer'] = timing
    return result


def paired_batches(backend, roots, paths, expected, pairs, clocks, payload, cpu_options=None):
    if pairs < 4: raise ValueError('Use at least four paired repeats')
    rows = []
    for number in range(1, pairs + 1):
        before = cpu_probe(clocks, payload, **(cpu_options or {}))
        order = ['ext4', 'ntfs'] if number % 2 else ['ntfs', 'ext4']
        batches = {name: checked_batch(backend, roots[name], paths, number, expected, clocks) for name in order}
        after = cpu_probe(clocks, payload, **(cpu_options or {}))
        ext4 = batches['ext4']['wall_mean_ms_per_attempted_file']
        ntfs = batches['ntfs']['wall_mean_ms_per_attempted_file']
        row = {'pair': number, 'order': order, 'cpu_before': before, 'batches': batches,
               'cpu_after': after, 'ext4_to_ntfs_wall_mean_ratio': ext4 / ntfs if ntfs else None}
        rows.append(row)
        print(f"WARM_PAIR {number} order={','.join(order)} ext4_ms_per_file={ext4:.5f} ntfs_ms_per_file={ntfs:.5f}", flush=True)
    return rows


def variation(rows):
    result = {}
    for workload in ('python', 'hash'):
        values = [row[side][workload]['wall_ms'] for row in rows for side in ('cpu_before', 'cpu_after')]
        positive = [value for value in values if value > 0]
        ratio = max(positive) / min(positive) if positive else None
        result[workload] = {'wall_ms': values, 'max_to_min_ratio': ratio,
                            'variation_above_25_percent': ratio is not None and ratio > 1.25}
    result['advisory_only'] = 'The 25% flag is a noise warning, not a significance test or a driver-performance verdict.'
    return result


def prepare_control(root, manifest, output_manifest):
    generated = bench.prepare(root, output_manifest, files=manifest['files'], fanout=manifest['fanout'], file_bytes=manifest['file_bytes'])
    if generated['paths'] != manifest['paths'] or generated['sha256'] != manifest['sha256']:
        raise ValueError('Generated NTFS bytes/path manifest differs from the Linux fixture')
    return generated


def filesystem_name(root):
    kernel = C.WinDLL('kernel32', use_last_error=True)
    kernel.GetVolumeInformationW.argtypes = [C.c_wchar_p, C.c_void_p, C.c_uint32, C.c_void_p,
                                            C.c_void_p, C.c_void_p, C.c_wchar_p, C.c_uint32]
    kernel.GetVolumeInformationW.restype = C.c_int
    name = C.create_unicode_buffer(64)
    if not kernel.GetVolumeInformationW(root, None, 0, None, None, None, name, len(name)):
        raise C.WinError(C.get_last_error())
    return name.value


def execute(args):
    if os.name != 'nt' or not bench.disposable_guest() or bench.is_elevated() is not False:
        raise ValueError('Run only as a verified non-elevated caller in the identified disposable EXT4LAB guest')
    # abspath is lexical; do NOT resolve/stat the ext4 tree before its timed traversal.
    ext4 = Path(os.path.abspath(args.ext4_root)); ntfs = Path(os.path.abspath(args.ntfs_root))
    report_path = Path(os.path.abspath(args.report)); manifest_path = Path(os.path.abspath(args.manifest))
    if not Path(args.ext4_root).is_absolute() or ext4.drive.upper() != 'R:' or any(
            path.drive.upper() != 'C:' for path in (ntfs, report_path, manifest_path)):
        raise ValueError('Use an absolute R: fixture root and C: control/manifest/report paths')
    ntfs = ntfs.resolve(); report_path = report_path.resolve(); control_base = Path(r'C:\Ext4Lab')
    if not ntfs.is_relative_to(control_base) or ntfs == control_base or ntfs.exists():
        raise ValueError(r'Use the private R: fixture and a new control directory below C:\Ext4Lab')
    if report_path.is_relative_to(ext4) or report_path.is_relative_to(ntfs):
        raise ValueError('Report must be outside both workload roots')
    if args.pairs < 4: raise ValueError('Use at least four paired repeats')
    if filesystem_name('C:\\').upper() != 'NTFS': raise ValueError('C: is not the expected NTFS control filesystem')
    manifest = json.loads(manifest_path.read_text(encoding='utf-8'))
    paths, _, errors, hashes = bench.load_paths(ext4, manifest_path)
    if errors or manifest.get('files') != 512 or manifest.get('file_bytes') != 4096 or len(paths) != 512 or len(hashes) != 512:
        raise ValueError('Use the verified 512 by 4KiB Linux-preseeded manifest')
    if not 1 <= args.count <= len(paths): raise ValueError('Invalid distinct sample count')
    selected = random.Random(args.seed).sample(paths, args.count)
    clocks = Clocks(); backend = bench.WindowsFiles(); directory_api = tree.directory_api()
    payload = bytes(range(256)) * 4096
    result = {'schema': 1, 'tag': args.tag, 'elevated': False, 'pid': os.getpid(),
              'python': sys.version, 'python_executable': sys.executable, 'python_isolated': sys.flags.isolated,
              'computer': os.environ.get('COMPUTERNAME'), 'user': os.environ.get('USERNAME'),
              'ext4_root': str(ext4), 'ntfs_root': str(ntfs), 'count': args.count, 'pairs_requested': args.pairs,
              'seed': args.seed, 'selected_paths': selected,
              'selected_paths_sha256': hashlib.sha256('\n'.join(selected).encode()).hexdigest(),
              'manifest_sha256': hashlib.sha256(manifest_path.read_bytes()).hexdigest(),
              'script_sha256': hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
              'benchmark_script_sha256': hashlib.sha256(Path(bench.__file__).read_bytes()).hexdigest(),
              'tree_script_sha256': hashlib.sha256(Path(tree.__file__).read_bytes()).hexdigest(),
              'clock_info': {name: vars(time.get_clock_info(name)) for name in ('perf_counter', 'process_time', 'thread_time', 'time')},
              'phase_order': [], 'cache_reset': False, 'performance_claim': False,
              'notes': ['First ext4 tree traversal precedes per-file opens, warm-up and NTFS control generation in this checker.',
                        'The NTFS tree traversal follows generation and is not a matched cold-cache comparison.',
                        'Warm roots use identical bytes, selected paths/order, caller and code within one process.',
                        'Batch outer timers include aggregation; process/thread CPU exclude descheduled/wait time as reported by Windows.',
                        'System wall and coarse GetTickCount64 uptime are clock references, not extra sub-ms latency measurements.',
                        'NTFS and ext4 still have different filesystems/virtual disks; ratios are descriptive, not isolated physical-storage costs.']}
    created = False; control_manifest = report_path.with_suffix('.ntfs-paths.json')
    try:
        result['phase_order'].append('initial_cpu_reference_without_ext4_io')
        result['initial_cpu_reference'] = cpu_probe(clocks, payload)
        result['phase_order'].append('first_ext4_tree')
        initial, timing = clocks.timed(lambda: tree.measure(directory_api, ext4))
        result['first_ext4_tree'] = {'result': initial, 'outer_timer': timing}
        if initial['files'] != 512 or initial['logical_bytes'] != 2097152:
            raise ValueError('The initial ext4 tree is not the verified fixture')
        result['cpu_after_first_tree'] = cpu_probe(clocks, payload)
        result['phase_order'].append('generate_ntfs_control_outside_comparison')
        prepare_control(ntfs, manifest, control_manifest); created = True
        ntfs_tree, timing = clocks.timed(lambda: tree.measure(directory_api, ntfs))
        result['first_ntfs_tree_after_generation'] = {'result': ntfs_tree, 'outer_timer': timing}
        if ntfs_tree['files'] != 512 or ntfs_tree['logical_bytes'] != 2097152:
            raise ValueError('NTFS control tree differs')
        result['phase_order'].append('warm_both')
        roots = {'ext4': ext4, 'ntfs': ntfs}
        result['warm_up'] = {name: checked_batch(backend, roots[name], selected, 1, hashes, clocks) for name in ('ext4', 'ntfs')}
        result['phase_order'].append('paired_warm_batches_with_cpu_controls')
        result['paired_repeats'] = paired_batches(backend, roots, selected, hashes, args.pairs, clocks, payload)
        result['cpu_variation'] = variation(result['paired_repeats'])
        result['phase_order'].append('post_file_timing_warm_whole_folder_controls')
        folders = []
        for number in range(1, 3):
            order = ['ext4', 'ntfs'] if number % 2 else ['ntfs', 'ext4']
            measured = {}
            for name in order:
                entry, timing = clocks.timed(lambda: tree.measure(directory_api, roots[name]))
                if entry['files'] != 512 or entry['logical_bytes'] != 2097152:
                    raise ValueError('Warm whole-folder totals differ')
                measured[name] = {'result': entry, 'outer_timer': timing}
            folders.append({'repeat': number, 'order': order, 'trees': measured})
        result['warm_tree_repeats'] = folders
        result['phase_order'].append('post_timing_inode_loader_probe')
        probes = []
        for _ in range(2):
            entry, timing = clocks.timed(lambda: tree.measure(directory_api, ext4 / 'dir-0000'))
            if entry['files'] != 32 or entry['logical_bytes'] != 32 * 4096:
                raise ValueError('Post-timing inode-loader directory differs')
            probes.append({'result': entry, 'outer_timer': timing})
        result['post_timing_inode_loader_probe'] = probes
        result['complete'] = True
    except Exception as error:
        result['complete'] = False; result['error'] = repr(error)
        raise
    finally:
        if created and ntfs.exists():
            # Only the new, run-owned C: control is ever recursively deleted.
            actual = ntfs.resolve()
            if actual != ntfs or not actual.is_relative_to(control_base) or actual == control_base:
                raise ValueError('Unsafe NTFS control cleanup target')
            shutil.rmtree(actual)
        result['ntfs_control_removed'] = created and not ntfs.exists()
        report_path.write_text(json.dumps(result, indent=2) + '\n', encoding='utf-8')
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--ext4-root', required=True); parser.add_argument('--manifest', required=True)
    parser.add_argument('--ntfs-root', required=True); parser.add_argument('--report', required=True)
    parser.add_argument('--count', type=int, default=200); parser.add_argument('--pairs', type=int, default=4)
    parser.add_argument('--seed', type=int, default=7); parser.add_argument('--tag', default='')
    args = parser.parse_args()
    try:
        result = execute(args)
        print('WARM_PROBE_REPORT ' + json.dumps(result), flush=True)
        return 0
    except Exception as error:
        print('WARM_PROBE_FAILED ' + repr(error), flush=True)
        return 1


if __name__ == '__main__': raise SystemExit(main())
