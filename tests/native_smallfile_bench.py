"""Measure ordinary read-only Windows open/read/close on an existing file fixture.

First means the first measured pass in this process, never a certified cold cache.
Use a precomputed manifest to avoid per-file discovery/stat calls before timing.
"""
import argparse
import ctypes as C
from collections import Counter
import getpass
import hashlib
import json
import math
import os
from pathlib import Path, PureWindowsPath
import platform
import random
import sys
import time

BUILD = Path(__file__).resolve().parents[1] / 'build'
READ_BYTES = 4096
FULL_READ_CHUNK = 65536


def summary(values):
    ordered = sorted(values)
    def percentile(q):
        return ordered[max(0, math.ceil(len(ordered) * q) - 1)] if ordered else None
    return {'count': len(ordered), 'min': ordered[0] if ordered else None,
            'mean': sum(ordered) / len(ordered) if ordered else None,
            'p50': percentile(.50), 'p95': percentile(.95), 'p99': percentile(.99),
            'max': ordered[-1] if ordered else None}


def relative_name(value):
    if not isinstance(value, str) or not value or '\0' in value:
        raise ValueError('Manifest paths must be nonempty strings')
    path = PureWindowsPath(value)
    reserved = {'CON', 'PRN', 'AUX', 'NUL', 'CONIN$', 'CONOUT$'} | {
        f'{prefix}{n}' for prefix in ('COM', 'LPT') for n in range(1, 10)}
    if path.drive or path.root or not path.parts or '..' in path.parts:
        raise ValueError(f'Expected a relative fixture file path: {value!r}')
    for part in path.parts:
        if ':' in part or part.rstrip(' .').split('.')[0].upper() in reserved:
            raise ValueError(f'Device/stream paths are not fixture files: {value!r}')
    return '/'.join(path.parts)


def load_paths(root, manifest):
    errors = []
    expected_hashes = {}
    if manifest:
        parsed = json.loads(Path(manifest).read_text(encoding='utf-8'))
        values = parsed['paths'] if isinstance(parsed, dict) else parsed
        if not isinstance(values, list): raise ValueError('Manifest must contain a paths list')
        paths = [relative_name(value) for value in values]
        if isinstance(parsed, dict):
            for name, digest in parsed.get('sha256', {}).items():
                normalized = relative_name(name)
                if not isinstance(digest, str) or len(digest) != 64 or any(c not in '0123456789abcdefABCDEF' for c in digest):
                    raise ValueError('Manifest SHA256 values must contain 64 hexadecimal digits')
                expected_hashes[normalized] = digest.lower()
        method = 'precomputed manifest; no per-file existence/stat probes'
    else:
        paths = []
        def walk(directory):
            try:
                with os.scandir(directory) as entries:
                    for entry in sorted(entries, key=lambda x: x.name):
                        try:
                            if entry.is_symlink() or getattr(entry, 'is_junction', lambda: False)(): continue
                            if entry.is_dir(follow_symlinks=False): walk(Path(entry.path))
                            elif entry.is_file(follow_symlinks=False):
                                paths.append(relative_name(Path(entry.path).relative_to(root).as_posix()))
                        except OSError as error:
                            errors.append({'path': entry.path, 'error': repr(error)})
            except OSError as error:
                errors.append({'path': str(directory), 'error': repr(error)})
        walk(root)
        method = 'directory enumeration before timing; may warm directory/inode metadata'
    if len(set(paths)) != len(paths): raise ValueError('Manifest has duplicate relative file paths')
    return paths, method, errors, expected_hashes


class WindowsFiles:
    """Ordinary buffered Win32 file APIs: no direct I/O, cache controls or writes."""
    def __init__(self):
        if os.name != 'nt': raise ValueError('The timed backend requires Windows')
        kernel = C.WinDLL('kernel32', use_last_error=True)
        ptr, u32 = C.c_void_p, C.c_uint32
        def api(name, result, *args):
            call = getattr(kernel, name); call.restype = result; call.argtypes = args; return call
        self.create = api('CreateFileW', ptr, C.c_wchar_p, u32, u32, ptr, u32, u32, ptr)
        self.read_file = api('ReadFile', C.c_int, ptr, ptr, u32, C.POINTER(u32), ptr)
        self.close_handle = api('CloseHandle', C.c_int, ptr)
        self.invalid = ptr(-1).value
        self.buffer = C.create_string_buffer(FULL_READ_CHUNK)
        self.used = u32()

    def open(self, path):
        handle = self.create(str(path), 0x80000000, 7, None, 3, 0x80, None)
        return handle, (C.get_last_error() or 31) if handle == self.invalid else None

    def read(self, handle, request=READ_BYTES):
        self.used.value = 0
        ok = self.read_file(handle, self.buffer, request, C.byref(self.used), None)
        return self.used.value, None if ok else (C.get_last_error() or 31)

    def data(self, count):
        return memoryview(self.buffer).cast('B')[:count]

    def close(self, handle):
        return None if self.close_handle(handle) else (C.get_last_error() or 31)


def measure(backend, path, workload, clock=time.perf_counter_ns):
    errors = []; stages = {}; count = 0; digest_value = None
    start = clock()
    handle, error = backend.open(path); opened = clock()
    stages['open'] = (opened - start) / 1000
    end = opened
    if error is not None:
        errors.append({'stage': 'open', 'win32': error})
    else:
        try:
            if workload != 'open':
                digest = hashlib.sha256() if workload == 'read-all-hash' else None
                while True:
                    used, error = backend.read(handle, READ_BYTES if workload == 'read4k' else FULL_READ_CHUNK)
                    count += used
                    if digest is not None and error is None and used: digest.update(backend.data(used))
                    if error is not None or workload == 'read4k' or not used: break
                if digest is not None and error is None: digest_value = digest.hexdigest()
                read = clock()
                stages['read'] = (read - opened) / 1000; end = read
                if error is not None: errors.append({'stage': 'read', 'win32': error})
        finally:
            error = backend.close(handle); closed = clock()
            stages['close'] = (closed - end) / 1000; end = closed
            if error is not None: errors.append({'stage': 'close', 'win32': error})
    return {'ok': not errors, 'total_us': (end - start) / 1000,
            'stages_us': stages, 'bytes': count, 'errors': errors, 'sha256': digest_value}


def is_elevated():
    if os.name != 'nt': return None
    kernel, security = C.WinDLL('kernel32', use_last_error=True), C.WinDLL('advapi32', use_last_error=True)
    ptr, u32 = C.c_void_p, C.c_uint32
    kernel.GetCurrentProcess.restype = ptr
    kernel.CloseHandle.argtypes = [ptr]
    security.OpenProcessToken.argtypes = [ptr, u32, C.POINTER(ptr)]
    security.GetTokenInformation.argtypes = [ptr, u32, ptr, u32, C.POINTER(u32)]
    token = ptr()
    if not security.OpenProcessToken(kernel.GetCurrentProcess(), 8, C.byref(token)):
        raise C.WinError(C.get_last_error())
    try:
        elevation, used = u32(), u32()
        if not security.GetTokenInformation(token, 20, C.byref(elevation), C.sizeof(elevation), C.byref(used)):
            raise C.WinError(C.get_last_error())
        return bool(elevation.value)
    finally: kernel.CloseHandle(token)


def batch(backend, root, paths, workload, pass_number, max_errors, expected_hashes):
    attempts = []; successful = []; stages = {name: [] for name in ('open', 'read', 'close')}
    events = Counter(); examples = []; bytes_read = 0; short = 0; empty = 0; verified = 0
    hashes = hashlib.sha256() if workload == 'read-all-hash' else None
    started = time.perf_counter()
    for name in paths:
        result = measure(backend, root.joinpath(*name.split('/')), workload)
        # Compare known content after the per-operation clock stopped.
        if result['sha256'] is not None:
            hashes.update((name + '\0' + result['sha256'] + '\n').encode('utf-8'))
            if name in expected_hashes:
                if result['sha256'] != expected_hashes[name]:
                    result['ok'] = False; result['errors'].append({'stage': 'digest', 'win32': None})
                else: verified += 1
        attempts.append(result['total_us']); bytes_read += result['bytes']
        if result['ok']:
            successful.append(result['total_us'])
            for stage, value in result['stages_us'].items(): stages[stage].append(value)
            if workload == 'read4k' and result['bytes'] < READ_BYTES:
                short += 1
            if workload != 'open' and result['bytes'] == 0: empty += 1
        for error in result['errors']:
            events[f"{error['stage']}:{error['win32']}"] += 1
            if len(examples) < max_errors: examples.append({'path': name, **error})
    elapsed = time.perf_counter() - started
    return {'pass': pass_number, 'pass_kind': 'first' if pass_number == 1 else 'repeat',
            'workload': workload, 'attempts': len(attempts), 'successes': len(successful),
            'failed_samples': len(attempts) - len(successful), 'error_events': sum(events.values()),
            'errors_by_stage_win32': dict(sorted(events.items())), 'error_examples': examples,
            'error_examples_omitted': sum(events.values()) - len(examples), 'bytes_read': bytes_read,
            'short_reads': short, 'empty_reads': empty, 'elapsed_seconds': elapsed,
            'wall_mean_ms_per_attempted_file': elapsed * 1000 / len(attempts),
            'operation_mean_ms_per_successful_file': sum(successful) / len(successful) / 1000 if successful else None,
            'sha256_in_timed_operation': workload == 'read-all-hash',
            'digests_verified_after_operation_timer': verified,
            'file_digests_set_sha256': hashes.hexdigest() if hashes is not None else None,
            'successful_ops_per_second': len(successful) / elapsed if elapsed else None,
            'success_latency_us': summary(successful), 'all_attempt_latency_us': summary(attempts),
            'successful_stage_latency_us': {name: summary(values) for name, values in stages.items()}}


def run(root, manifest=None, samples=None, passes=3, workload='both', order='open-first', seed=7,
        report=None, tag='', max_errors=25, require_non_elevated=False, backend=None, quiet=False):
    elevated = is_elevated()
    if require_non_elevated and elevated is not False:
        raise ValueError('This comparison requires a verified non-elevated Windows process token')
    root = Path(root).resolve()
    if not root.is_dir(): raise ValueError('The fixture must be an existing directory')
    if passes < 1 or max_errors < 0: raise ValueError('Passes must be positive; max-errors must be nonnegative')
    if report and Path(report).resolve().is_relative_to(root):
        raise ValueError('Write the report outside the read-only fixture directory')
    if manifest is None and (root / 'bench-paths.json').is_file(): manifest = root / 'bench-paths.json'
    paths, discovery, discovery_errors, expected_hashes = load_paths(root, manifest)
    if not paths: raise ValueError('The fixture contains no selected files')
    count = min(1000, len(paths)) if samples is None else samples
    if count < 1 or count > len(paths): raise ValueError(f'Requested {count} unique samples but fixture provides {len(paths)}')
    selected = random.Random(seed).sample(paths, count)
    if workload not in ('both', 'open', 'read4k', 'read-all', 'read-all-hash') or order not in ('open-first', 'read-first'):
        raise ValueError('Invalid workload or order')
    modes = ['open', 'read4k'] if order == 'open-first' else ['read4k', 'open']
    if workload != 'both': modes = [workload]
    backend = backend or WindowsFiles()
    if not quiet:
        print('Read-only buffered Windows APIs. First/repeat describe measured passes; cache state is uncontrolled.', flush=True)
        print('Setup: ' + discovery + '. Workload order: ' + ', '.join(modes) + '.', flush=True)
    rows = []
    for number in range(1, passes + 1):
        for mode in modes:
            row = batch(backend, root, selected, mode, number, max_errors, expected_hashes); rows.append(row)
            if not quiet:
                latency = row['success_latency_us']
                def show(value): return 'n/a' if value is None else f'{value:.2f}'
                print(f"pass={number} {row['pass_kind']} {mode} attempts={row['attempts']} ok={row['successes']} "
                      f"errors={row['failed_samples']} short_reads={row['short_reads']} "
                      f"p50_us={show(latency['p50'])} p95_us={show(latency['p95'])} p99_us={show(latency['p99'])} "
                      f"wall_mean_ms_per_file={row['wall_mean_ms_per_attempted_file']:.4f}", flush=True)
    output = {'schema': 1, 'tag': tag, 'fixture': str(root), 'manifest': str(manifest) if manifest else None,
              'platform': platform.platform(), 'python': sys.version.split()[0], 'user': getpass.getuser(), 'elevated': elevated,
              'computer': os.environ.get('COMPUTERNAME'), 'api': 'CreateFileW GENERIC_READ/share7/OPEN_EXISTING/normal; buffered ReadFile; CloseHandle',
              'read4k_request_bytes': READ_BYTES, 'full_read_chunk_bytes': FULL_READ_CHUNK,
              'full_read_stops_at': 'successful zero-byte EOF', 'cache_reset': False, 'first_pass_is_cold': False,
              'discovery': discovery, 'discovery_errors': discovery_errors,
              'available_paths': len(paths), 'requested_samples': samples, 'unique_selected_paths': len(selected),
              'selected_paths_sha256': hashlib.sha256('\n'.join(selected).encode('utf-8')).hexdigest(),
              'selected_paths': selected, 'seed': seed, 'workload_order': modes, 'passes': passes,
              'percentiles': 'nearest rank; microseconds; headline distribution contains successful complete operations only',
              'manifest_digest_count': len(expected_hashes), 'short_reads_are_errors': False,
              'limitations': ['First pass is not certified cold; no cache eviction or cache reset is attempted.',
                              'Each workload uses the same path order; earlier workloads/passes can warm later ones.',
                              'Latencies include Python/ctypes and clock overhead plus Windows/driver/storage work; they do not isolate disk service time.',
                              'Whole-batch wall mean includes path construction, digest comparison, and sample bookkeeping; percentiles measure individual operations.',
                              'read-all-hash includes SHA256 creation/update/finalization; expected-digest comparison follows the per-operation timer.',
                              'Short successful reads are reported separately and may represent legitimate small/empty files.'],
              'results': rows}
    if report: Path(report).write_text(json.dumps(output, indent=2) + '\n', encoding='utf-8')
    return output


def disposable_guest():
    if os.name != 'nt' or os.environ.get('COMPUTERNAME') != 'EXT4LAB': return False
    import winreg
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r'HARDWARE\DESCRIPTION\System\BIOS') as key:
            return (winreg.QueryValueEx(key, 'SystemManufacturer')[0] == 'ext4-win' and
                    winreg.QueryValueEx(key, 'SystemProductName')[0] == 'Ext4Win-Lab')
    except OSError: return False


def prepare(root, manifest=None, files=512, fanout=32, file_bytes=4096):
    root = Path(root).resolve(); manifest = Path(manifest).resolve() if manifest else root / 'bench-paths.json'
    if not (root.is_relative_to(BUILD.resolve()) and root != BUILD.resolve()) and not disposable_guest():
        raise ValueError('Generation is restricted to a new directory under checkout build/ or the identified disposable EXT4LAB guest')
    if not (manifest.is_relative_to(BUILD.resolve()) or disposable_guest()):
        raise ValueError('The generated manifest must remain under build/ or in the disposable guest')
    if root.exists() or manifest.exists(): raise ValueError('Generation never overwrites an existing fixture or manifest')
    if not (1 <= files <= 4096 and 1 <= fanout <= 128 and 1 <= file_bytes <= 65536 and files * file_bytes <= 32 * 1024**2):
        raise ValueError('Use 1..4096 files, fanout1..128, file size1..65536, at most32MiB of generated data')
    root.mkdir(parents=True)
    paths = []; hashes = {}
    for index in range(files):
        name = f'dir-{index // fanout:04d}/file-{index:06d}.bin'
        path = root / name; path.parent.mkdir(exist_ok=True)
        block = bytes((index + byte) % 251 for byte in range(min(file_bytes, 4096)))
        value = (block * ((file_bytes + len(block) - 1) // len(block)))[:file_bytes]
        with path.open('xb') as stream:
            if stream.write(value) != len(value): raise OSError('Short fixture write')
            stream.flush(); os.fsync(stream.fileno())
        paths.append(name)
        hashes[name] = hashlib.sha256(value).hexdigest()
    metadata = {'schema': 1, 'paths': paths, 'file_bytes': file_bytes, 'files': files, 'fanout': fanout,
                'paths_sha256': hashlib.sha256('\n'.join(paths).encode()).hexdigest(), 'sha256': hashes}
    with manifest.open('x', encoding='utf-8') as stream: json.dump(metadata, stream, indent=2); stream.write('\n')
    return metadata


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='command', required=True)
    bench = commands.add_parser('run', help='Read an existing fixture; never creates or modifies fixture files')
    bench.add_argument('root', type=Path); bench.add_argument('--manifest', type=Path)
    bench.add_argument('--samples', '--count', type=int); bench.add_argument('--passes', type=int, default=3)
    bench.add_argument('--workload', choices=('both', 'open', 'read4k', 'read-all', 'read-all-hash'), default='both')
    bench.add_argument('--order', choices=('open-first', 'read-first'), default='open-first')
    bench.add_argument('--seed', type=int, default=7); bench.add_argument('--tag', default='')
    bench.add_argument('--require-non-elevated', action='store_true')
    bench.add_argument('--max-errors', type=int, default=25); bench.add_argument('--report', type=Path)
    generator = commands.add_parser('prepare', help='Generate a NEW small disposable fixture under build/ or EXT4LAB only')
    generator.add_argument('root', type=Path); generator.add_argument('--manifest', type=Path)
    generator.add_argument('--files', type=int, default=512); generator.add_argument('--fanout', type=int, default=32)
    generator.add_argument('--bytes', type=int, default=4096, dest='file_bytes')
    args = parser.parse_args(); values = vars(args); command = values.pop('command')
    try:
        if command == 'prepare':
            result = prepare(**values)
            print(f"Generated {result['files']} files; manifest {args.manifest or args.root / 'bench-paths.json'}", flush=True)
            return 0
        result = run(**values)
        print('SMALLFILE_BENCH_REPORT ' + json.dumps(result), flush=True)
        return 1 if result['discovery_errors'] or any(row['failed_samples'] for row in result['results']) else 0
    except (OSError, ValueError, KeyError) as error:
        parser.exit(2, f'{error}\n')


if __name__ == '__main__':
    raise SystemExit(main())
