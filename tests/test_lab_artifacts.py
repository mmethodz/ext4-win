"""Mock image ownership, process handles and QMP; never create VM images."""
import json
from pathlib import Path
import stat
import sys
from types import SimpleNamespace
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent / 'guest'))
import lab_artifacts as artifacts

ROOT = Path(__file__).resolve().parents[1]


class ImageDisposalTests(unittest.TestCase):
    def setUp(self):
        self.files = {ROOT / 'owned-test.raw': SimpleNamespace(st_mode=stat.S_IFREG,
                      st_file_attributes=0, st_nlink=1, st_dev=1, st_ino=42, st_size=4096)}
        self.original_plain = artifacts._plain
        def plain(path, *, directory=False):
            if directory:
                return self.original_plain(path, directory=True)
            if path not in self.files:
                raise FileNotFoundError(path)
            return self.files[path]
        self.plain = mock.patch.object(artifacts, '_plain', side_effect=plain)
        self.unlink = mock.patch.object(Path, 'unlink', autospec=True,
                                       side_effect=lambda path, **kwargs: self.files.pop(path))
        self.plain.start()
        self.deleted = self.unlink.start()
        self.addCleanup(self.plain.stop)
        self.addCleanup(self.unlink.stop)

    def test_default_disposes_only_explicit_owned_names(self):
        result = artifacts.dispose_run_images(ROOT, ['owned-test.raw', 'absent.iso'])
        self.assertEqual((result['deleted_count'], result['remaining_count'], result['missing_count']), (1, 0, 1))
        self.assertEqual(result['deleted_bytes'], 4096)
        self.deleted.assert_called_once_with(ROOT / 'owned-test.raw')

    def test_keep_images_is_explicit_and_never_unlinks(self):
        result = artifacts.dispose_run_images(ROOT, ['owned-test.raw'], keep_images=True)
        self.assertEqual((result['deleted_count'], result['remaining_count']), (0, 1))
        self.deleted.assert_not_called()

    def test_all_paths_are_validated_before_any_deletion(self):
        for invalid in ('../base.qcow2', 'C:\\base.vhd', '/base.raw', 'owned.raw:stream',
                        'logs.txt', 'nested/../base.iso'):
            with self.subTest(path=invalid), self.assertRaises(ValueError):
                artifacts.dispose_run_images(ROOT, ['owned-test.raw', invalid])
        self.deleted.assert_not_called()


class ReparseAndProcessTests(unittest.TestCase):
    def test_hardlinked_file_is_refused(self):
        info = SimpleNamespace(st_mode=stat.S_IFREG, st_file_attributes=0, st_nlink=2)
        with mock.patch.object(Path, 'lstat', return_value=info), self.assertRaises(ValueError):
            artifacts._plain(ROOT / 'linked.vhd')

    def test_reparse_file_is_refused(self):
        info = SimpleNamespace(st_mode=stat.S_IFREG, st_file_attributes=0x400, st_nlink=1)
        with mock.patch.object(Path, 'lstat', return_value=info), self.assertRaises(ValueError):
            artifacts._plain(ROOT / 'redirect.vhd')

    def test_reparse_parent_is_refused(self):
        info = SimpleNamespace(st_mode=stat.S_IFDIR, st_file_attributes=0x400, st_nlink=1)
        with mock.patch.object(Path, 'lstat', return_value=info), self.assertRaises(ValueError):
            artifacts._owned_path(ROOT, 'redirect/foreign.vhd')

    def test_missing_monitor_requires_explicit_never_started(self):
        with mock.patch.object(artifacts, 'validate_run_directory', return_value=ROOT), \
             mock.patch.object(artifacts, '_plain', side_effect=FileNotFoundError):
            self.assertFalse(artifacts.run_guest_stopped(ROOT))
            self.assertTrue(artifacts.run_guest_stopped(ROOT, never_started=True))

    @unittest.skipUnless(sys.platform == 'win32', 'Windows process-handle contract')
    def test_live_and_exited_process_handle_status(self):
        kernel = mock.Mock()
        kernel.OpenProcess.return_value = 123
        with mock.patch.object(artifacts, 'validate_run_directory', return_value=ROOT), \
             mock.patch.object(artifacts, '_plain'), \
             mock.patch.object(Path, 'read_text', return_value=json.dumps({'pid': 123})), \
             mock.patch.object(artifacts.ctypes, 'WinDLL', return_value=kernel):
            kernel.WaitForSingleObject.return_value = 258
            self.assertFalse(artifacts.run_guest_stopped(ROOT))
            kernel.WaitForSingleObject.return_value = 0
            self.assertTrue(artifacts.run_guest_stopped(ROOT))
        self.assertEqual(kernel.CloseHandle.call_count, 2)

    @unittest.skipUnless(sys.platform == 'win32', 'Windows process-handle contract')
    def test_access_denied_is_not_shutdown_confirmation(self):
        kernel = mock.Mock()
        kernel.OpenProcess.return_value = None
        with mock.patch.object(artifacts, 'validate_run_directory', return_value=ROOT), \
             mock.patch.object(artifacts, '_plain'), \
             mock.patch.object(Path, 'read_text', return_value=json.dumps({'pid': 123})), \
             mock.patch.object(artifacts.ctypes, 'WinDLL', return_value=kernel), \
             mock.patch.object(artifacts.ctypes, 'get_last_error', return_value=5):
            self.assertFalse(artifacts.run_guest_stopped(ROOT))

    def test_qmp_shutdown_requires_exact_owned_disk_paths(self):
        calls = []
        def qmp(command):
            calls.append(command)
            if command == 'query-name':
                return {'name': 'Ext4Win-Lab'}
            return [{'inserted': {'file': str(ROOT / 'other-run' / 'fixture.vhd')}}]
        context = mock.MagicMock()
        context.__enter__.return_value = qmp
        fake_lab = SimpleNamespace(monitor=mock.Mock(return_value=context))
        with mock.patch.object(artifacts, 'run_guest_stopped', return_value=False), \
             mock.patch.object(Path, 'read_text', return_value=json.dumps({'pid': 123, 'port': 1234})), \
             mock.patch.dict(sys.modules, {'qemu_lab': fake_lab}):
            self.assertFalse(artifacts.stop_owned_guest(ROOT, ['driver-test.qcow2', 'fixture.vhd']))
        self.assertNotIn('quit', calls)

    def test_matching_qmp_disks_still_require_confirmed_process_exit(self):
        calls = []
        def qmp(command):
            calls.append(command)
            if command == 'query-name':
                return {'name': 'Ext4Win-Lab'}
            return [{'inserted': {'file': str(ROOT / name)}}
                    for name in ('driver-test.qcow2', 'fixture.vhd')]
        context = mock.MagicMock()
        context.__enter__.return_value = qmp
        fake_lab = SimpleNamespace(monitor=mock.Mock(return_value=context))
        with mock.patch.object(artifacts, 'run_guest_stopped', side_effect=[False, True]), \
             mock.patch.object(Path, 'read_text', return_value=json.dumps({'pid': 123, 'port': 1234})), \
             mock.patch.dict(sys.modules, {'qemu_lab': fake_lab}):
            self.assertTrue(artifacts.stop_owned_guest(ROOT, ['driver-test.qcow2', 'fixture.vhd']))
        self.assertIn('quit', calls)


if __name__ == '__main__':
    unittest.main()
