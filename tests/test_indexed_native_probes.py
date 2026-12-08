"""Verify native negative-probe status capture without installing a driver."""
import contextlib
import ctypes as C
import io
import os
from pathlib import Path
import tempfile
import unittest

import indexed_create as target


class FakeKernel:
    def __init__(self, error=50, allowed=False):
        self.error, self.allowed, self.closed = error, allowed, []

    def CreateFileW(self, *args):
        assert args[1:6] == (0x40000000, 7, None, 1, 0x80)
        C.set_last_error(self.error)
        return 123 if self.allowed else C.c_void_p(-1).value

    def CreateDirectoryW(self, *args):
        C.set_last_error(self.error)
        return int(self.allowed)

    def CloseHandle(self, handle):
        self.closed.append(handle)
        C.set_last_error(999)  # Closing cannot overwrite the captured status.
        return 1


@unittest.skipUnless(os.name == 'nt', 'uses Windows last-error semantics')
class NativeProbeTests(unittest.TestCase):
    def setUp(self):
        self.output = io.StringIO()
        self.redirect = contextlib.redirect_stdout(self.output)
        self.redirect.__enter__()

    def tearDown(self):
        self.redirect.__exit__(None, None, None)

    def test_exact_50_both_operations(self):
        for directory in (False, True):
            kernel = FakeKernel()
            self.assertEqual(target.native_creation_refusal(kernel, 'unused', directory), 50)
            self.assertEqual(kernel.closed, [])
        self.assertIn('"actual_winerror": 50', self.output.getvalue())

    def test_other_status_is_rejected(self):
        for directory in (False, True):
            with self.assertRaisesRegex(ValueError, '"actual_winerror": 5'):
                target.native_creation_refusal(FakeKernel(error=5), 'unused', directory)

    def test_unexpected_file_success_closes_handle(self):
        kernel = FakeKernel(allowed=True)
        with self.assertRaisesRegex(ValueError, '"actual_winerror": 0'):
            target.native_creation_refusal(kernel, 'unused')
        self.assertEqual(kernel.closed, [123])

    def test_unexpected_mkdir_success_is_rejected(self):
        kernel = FakeKernel(allowed=True)
        with self.assertRaisesRegex(ValueError, '"allowed": true'):
            target.native_creation_refusal(kernel, 'unused', True)
        self.assertEqual(kernel.closed, [])

    def test_native_ntfs_exists_errors(self):
        # Only disposable ordinary files below build are touched; no ext4 mount,
        # device, guest, driver installation, or filesystem image is involved.
        output = target.ROOT/'build/indexed-native-probes'
        output.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(dir=output) as temporary:
            folder = Path(temporary)
            existing = folder/'exists.txt'
            existing.write_bytes(b'unchanged')
            kernel = target.native_namespace_api()
            self.assertIn(target.native_creation_refusal(kernel, existing, expected=(80, 183)), (80, 183))
            self.assertEqual(target.native_creation_refusal(kernel, folder, True, expected=(183,)), 183)
            self.assertEqual(existing.read_bytes(), b'unchanged')


if __name__ == '__main__':
    unittest.main()
