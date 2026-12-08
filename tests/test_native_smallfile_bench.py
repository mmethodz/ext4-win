"""Small, disposable tests for benchmark accounting and ordinary Windows APIs."""
import hashlib
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parent))
import native_smallfile_bench as bench


class FakeFiles:
    def __init__(self, data=None, open_errors=None, read_errors=None, close_errors=None):
        self.files = data or {}; self.open_errors = open_errors or {}; self.read_errors = read_errors or {}
        self.close_errors = close_errors or {}; self.closed = []; self.opens = []; self.last = b''

    def open(self, path):
        name = path.name; self.opens.append(name)
        return [name, 0], self.open_errors.get(name)

    def read(self, handle, request):
        name, offset = handle
        if name in self.read_errors: return 0, self.read_errors[name]
        self.last = self.files.get(name, b'x' * 4096)[offset:offset + request]
        handle[1] += len(self.last)
        return len(self.last), None

    def data(self, count): return self.last[:count]

    def close(self, handle):
        self.closed.append(handle[0]); return self.close_errors.get(handle[0])


class BenchmarkTests(unittest.TestCase):
    def setUp(self):
        bench.BUILD.mkdir(exist_ok=True)
        self.temp = tempfile.TemporaryDirectory(prefix='bench-unit-', dir=bench.BUILD)
        self.base = Path(self.temp.name).resolve()
        self.assertTrue(self.base.is_relative_to(bench.BUILD.resolve()))

    def tearDown(self):
        # All recursive cleanup is confined to this newly created build directory.
        self.assertTrue(self.base.resolve().is_relative_to(bench.BUILD.resolve()))
        self.temp.cleanup()

    def fixture(self, paths):
        root = self.base / 'fixture'; root.mkdir()
        manifest = self.base / 'paths.json'; manifest.write_text(json.dumps({'paths': paths}))
        return root, manifest

    def test_percentiles_and_empty_results(self):
        result = bench.summary([100, 1, 3, 2])
        self.assertEqual((result['count'], result['p50'], result['p95'], result['p99']), (4, 2, 100, 100))
        self.assertIsNone(bench.summary([])['p50'])

    def test_unsafe_manifest_names_and_duplicates(self):
        for value in ('../outside', 'C:\\file', '\\\\server\\file', '/absolute', 'file:stream', 'NUL.txt', 'x/COM1', ''):
            with self.subTest(value=value), self.assertRaises(ValueError): bench.relative_name(value)
        root, manifest = self.fixture(['same/file', 'same\\file'])
        with self.assertRaises(ValueError): bench.load_paths(root, manifest)
        self.assertNotEqual(bench.relative_name('CaseTwin'), bench.relative_name('casetwin'))

    def test_read_hash_timing_and_error_cleanup(self):
        data = b'payload' * 10000
        backend = FakeFiles({'a.bin': data})
        result = bench.measure(backend, Path('a.bin'), 'read-all-hash', clock=iter((0, 1000, 2000, 3000)).__next__)
        self.assertEqual(result['bytes'], len(data)); self.assertEqual(result['sha256'], hashlib.sha256(data).hexdigest())
        self.assertEqual(result['total_us'], 3); self.assertEqual(backend.closed, ['a.bin'])
        backend = FakeFiles(read_errors={'bad': 5}, close_errors={'bad': 6})
        result = bench.measure(backend, Path('bad'), 'read4k')
        self.assertFalse(result['ok']); self.assertEqual(len(result['errors']), 2); self.assertEqual(backend.closed, ['bad'])
        backend = FakeFiles(open_errors={'missing': 2})
        self.assertFalse(bench.measure(backend, Path('missing'), 'open')['ok']); self.assertFalse(backend.closed)

    def test_manifest_no_per_file_probes_and_sample_accounting(self):
        # These child files intentionally do not exist; discovery must not stat/open them.
        root, manifest = self.fixture(['a.bin', 'b.bin', 'missing.bin'])
        backend = FakeFiles(open_errors={'missing.bin': 2})
        output = bench.run(root, manifest, samples=3, passes=2, backend=backend, quiet=True)
        self.assertEqual(len(output['results']), 4)
        for result in output['results']:
            self.assertEqual((result['attempts'], result['successes'], result['failed_samples']), (3, 2, 1))
            self.assertEqual(result['errors_by_stage_win32'], {'open:2': 1})
            self.assertGreaterEqual(result['wall_mean_ms_per_attempted_file'], 0)
        self.assertFalse(output['cache_reset']); self.assertFalse(output['first_pass_is_cold'])
        repeated = bench.run(root, manifest, samples=3, passes=1, backend=FakeFiles(), quiet=True)
        self.assertEqual(output['selected_paths_sha256'], repeated['selected_paths_sha256'])
        with self.assertRaises(ValueError): bench.run(root, manifest, samples=4, backend=backend, quiet=True)
        with self.assertRaises(ValueError): bench.run(root, manifest, report=root / 'result.json', backend=backend, quiet=True)

    def test_digest_mismatch_and_error_example_limits(self):
        root, manifest = self.fixture(['a.bin', 'b.bin'])
        manifest.write_text(json.dumps({'paths': ['a.bin','b.bin'], 'sha256': {'a.bin': '0' * 64, 'b.bin': '0' * 64}}))
        output = bench.run(root, manifest, passes=1, workload='read-all-hash', max_errors=1, backend=FakeFiles(), quiet=True)
        row = output['results'][0]
        self.assertEqual((row['failed_samples'], row['error_events'], len(row['error_examples']), row['error_examples_omitted']), (2,2,1,1))
        self.assertEqual(row['success_latency_us']['count'], 0)

    def test_generator_guard_and_ownership(self):
        with patch.object(bench, 'disposable_guest', return_value=False):
            unsafe = Path(tempfile.gettempdir()) / ('ext4-bench-forbidden-' + uuid.uuid4().hex)
            with self.assertRaises(ValueError): bench.prepare(unsafe, files=1)
            self.assertFalse(unsafe.exists())
        root = self.base / 'generated'; result = bench.prepare(root, files=5, fanout=2, file_bytes=4096)
        self.assertEqual(len(result['paths']), 5)
        for name in result['paths']:
            self.assertEqual(hashlib.sha256((root / name).read_bytes()).hexdigest(), result['sha256'][name])
        with self.assertRaises(ValueError): bench.prepare(root, files=5)

    def test_non_elevated_requirement(self):
        root, manifest = self.fixture(['a.bin'])
        with patch.object(bench, 'is_elevated', return_value=True):
            with self.assertRaises(ValueError):
                bench.run(root, manifest, require_non_elevated=True, backend=FakeFiles(), quiet=True)
        with patch.object(bench, 'is_elevated', return_value=False):
            result = bench.run(root, manifest, passes=1, require_non_elevated=True, backend=FakeFiles(), quiet=True)
            self.assertFalse(result['elevated'])

    @unittest.skipUnless(os.name == 'nt', 'Ordinary Win32 smoke requires Windows')
    def test_windows_read_only_smoke_under_build(self):
        root = self.base / 'windows'; metadata = bench.prepare(root, files=8, fanout=4, file_bytes=4096)
        before = {name: ((root / name).read_bytes(), (root / name).stat().st_mtime_ns) for name in metadata['paths']}
        for mode in ('both', 'read-all-hash'):
            report = self.base / (mode + '.json')
            output = bench.run(root, samples=8, passes=2, workload=mode, report=report, quiet=True)
            for row in output['results']:
                self.assertEqual((row['attempts'], row['successes'], row['failed_samples']), (8,8,0))
                if row['workload'] != 'open': self.assertEqual(row['bytes_read'], 8 * 4096)
                if row['workload'] == 'read-all-hash': self.assertEqual(row['digests_verified_after_operation_timer'], 8)
        after = {name: ((root / name).read_bytes(), (root / name).stat().st_mtime_ns) for name in metadata['paths']}
        self.assertEqual(before, after)


if __name__ == '__main__':
    unittest.main(verbosity=2)
