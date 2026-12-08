"""Probe classification tests; these do not substitute for the mounted test."""
import unittest
from pathlib import Path
from native_identity_remap import check


class Backend:
    def __init__(self, error=None):
        self.error, self.opens, self.closed = error, [], []

    def open(self, path):
        handle = len(self.opens) + 1
        self.opens.append(handle)
        return handle, self.error

    def read(self, handle):
        return 6, None

    def data(self, used):
        return b'owner\n'

    def close(self, handle):
        self.closed.append(handle)
        return None


class IdentityProbeTests(unittest.TestCase):
    def test_exact_native_access_denial(self):
        backend = Backend(5)
        result = check(Path('unused'), False, backend)
        self.assertEqual(result['access_denied'], [5] * 8)
        self.assertEqual(len(backend.opens), 8)
        self.assertEqual(backend.closed, [])

    def test_allowed_uses_eight_fresh_closed_handles(self):
        backend = Backend()
        self.assertTrue(check(Path('unused'), True, backend)['allowed'])
        self.assertEqual(backend.opens, list(range(1, 9)))
        self.assertEqual(backend.closed, backend.opens)

    def test_other_native_error_is_not_an_access_denial(self):
        with self.assertRaises(OSError):
            check(Path('unused'), False, Backend(32))

    def test_unexpected_grant_is_closed_and_rejected(self):
        backend = Backend()
        with self.assertRaises(AssertionError):
            check(Path('unused'), False, backend)
        self.assertEqual(backend.closed, [1])


if __name__ == '__main__':
    unittest.main()
