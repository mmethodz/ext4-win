"""Tiny fake-media tests for named read-only runs; never launch QEMU or storage tools."""
import json
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent / 'guest'))
with mock.patch.dict(os.environ, {'SystemRoot': os.environ.get('SystemRoot', 'C:/Windows')}):
    import qemu_lab as lab


DIGEST = b'\x12' * 32
ORIGINAL_BOOT = lab.boot


class NamedReadOnlyCleanupTests(unittest.TestCase):
    def setUp(self):
        build = Path(__file__).resolve().parents[1] / 'build'
        build.mkdir(exist_ok=True)
        self.temporary = tempfile.TemporaryDirectory(dir=build)
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name).resolve()
        self.shared = self.root / 'standalone'
        self.shared.mkdir()
        (self.shared / 'stage.txt').write_text('Complete')
        self.system = self.shared / 'system.qcow2'
        self.firmware = self.shared / 'uefi-vars.fd'
        self.answer = self.shared / 'answer.iso'
        for path in (self.system, self.firmware, self.answer, self.shared / 'fixture.vhd'):
            path.write_bytes(b'shared input')
        (self.shared / 'fixture.sha256').write_text(DIGEST.hex())
        self.events = []
        self.processes = []
        self.directory = self.shared / 'runs' / 'case'
        constants = mock.patch.multiple(lab, LAB=self.shared, SYS=self.system, FIRMWARE=self.firmware,
                                        ANSWER=self.answer, BUILD=self.root)
        constants.start()
        self.addCleanup(constants.stop)
        self.patches = []
        self.patch('prepare_disks', side_effect=self.prepare)
        self.patch('make_answer', side_effect=lambda path, credential=None: path.write_bytes(b'fake ISO'))
        self.patch('fixture_digest', side_effect=self.digest)
        self.boot = self.patch('boot', side_effect=self.guest)
        self.stopped = self.patch('run_guest_stopped', return_value=True)
        self.stop = self.patch('stop_owned_guest', return_value=True)
        original_dispose = lab.dispose_run_images

        def dispose(*args, **kwargs):
            self.events.append(('dispose', args[0]))
            return original_dispose(*args, **kwargs)

        self.dispose = self.patch('dispose_run_images', side_effect=dispose)

    def patch(self, name, **kwargs):
        patcher = mock.patch.object(lab, name, **kwargs)
        value = patcher.start()
        self.addCleanup(patcher.stop)
        return value

    def prepare(self, directory, source=None):
        (directory / 'fixture.vhd').write_bytes(b'fake fixture')
        (directory / 'spacer.raw').write_bytes(b'fake spacer')
        (directory / 'fixture.sha256').write_text(DIGEST.hex())

    def digest(self, path):
        self.events.append(('digest', path))
        return DIGEST

    def guest(self, stage, accelerator, directory, *, on_started=None):
        self.events.append(('guest', stage))
        process = mock.Mock()
        process.poll.return_value = 0
        self.processes.append(process)
        if on_started is not None:
            on_started(process)
        (directory / 'driver-test.qcow2').write_bytes(b'fake overlay')
        (directory / 'monitor.json').write_text(json.dumps({'pid': 123, 'port': 12345}))
        (directory / f'{stage.lower()}-serial.log').write_text('fake guest output')
        return True

    def invoke(self, *args, named=True):
        argv = ['qemu_lab.py', *(['--run-name', 'case'] if named else []), *args]
        with mock.patch.object(sys, 'argv', argv):
            lab.main()

    def test_default_disposes_only_owned_media_after_final_digest(self):
        self.invoke()
        self.assertEqual([event for event in self.events if event[0] == 'guest'], [('guest', 'Mount'), ('guest', 'Restore')])
        final_digest = self.events.index(('digest', self.directory / 'fixture.vhd'))
        self.assertLess(final_digest, next(i for i, event in enumerate(self.events) if event[0] == 'dispose'))
        self.assertTrue(all(not (self.directory / name).exists() for name in lab.NAMED_IMAGES))
        self.assertTrue((self.directory / 'restore-serial.log').is_file())
        self.assertEqual(json.loads((self.directory / 'read-only-result.json').read_text())['status'], 'passed')
        self.assertEqual((self.directory / 'stage.txt').read_text(), 'Complete')
        self.assertFalse((self.directory / 'runner.lock').exists())
        for path in (self.system, self.firmware, self.answer):
            self.assertEqual(path.read_bytes(), b'shared input')

    def test_keep_images_allows_resume_then_default_cleanup(self):
        self.invoke('--keep-images')
        self.assertTrue(all((self.directory / name).exists() for name in lab.NAMED_IMAGES))
        (self.directory / 'stage.txt').write_text('Restore')
        self.events.clear()
        self.invoke()
        self.assertEqual([event for event in self.events if event[0] == 'guest'], [('guest', 'Restore')])
        self.assertFalse((self.directory / 'fixture.vhd').exists())

    def test_stopped_guest_failure_is_cleaned_and_disposed_run_cannot_resume(self):
        def failed(stage, accelerator, directory, **kwargs):
            self.guest(stage, accelerator, directory, **kwargs)
            raise RuntimeError('mock guest failed')
        self.boot.side_effect = failed
        with self.assertRaisesRegex(RuntimeError, 'mock guest failed'):
            self.invoke()
        self.assertFalse((self.directory / 'fixture.vhd').exists())
        self.assertEqual(json.loads((self.directory / 'read-only-result.json').read_text())['reason'], 'mock guest failed')
        self.boot.reset_mock()
        self.dispose.reset_mock()
        with self.assertRaisesRegex(ValueError, 'disposed its images'):
            self.invoke()
        self.boot.assert_not_called()
        self.dispose.assert_not_called()
        self.assertFalse((self.directory / 'runner.lock').exists())

    def test_unconfirmed_guest_retains_images_and_blocks_resume(self):
        def failed(stage, accelerator, directory, **kwargs):
            self.guest(stage, accelerator, directory, **kwargs)
            self.processes[-1].poll.return_value = None
            raise RuntimeError('mock interrupted guest')
        self.boot.side_effect = failed
        self.stopped.return_value = False
        self.stop.return_value = False
        with self.assertRaisesRegex(RuntimeError, 'mock interrupted guest'):
            self.invoke()
        self.dispose.assert_not_called()
        self.stop.assert_called_once_with(self.directory, ('driver-test.qcow2', 'fixture.vhd'))
        self.assertTrue((self.directory / 'fixture.vhd').exists())
        self.assertEqual(json.loads((self.directory / 'images-cleanup.json').read_text())['status'], 'blocked')
        self.boot.reset_mock()
        with self.assertRaisesRegex(ValueError, 'shutdown is confirmed'):
            self.invoke()
        self.boot.assert_not_called()

    def test_existing_lock_is_never_released_or_cleaned_by_another_invocation(self):
        self.directory.mkdir(parents=True)
        lock = self.directory / 'runner.lock'
        lock.write_text('other owner')
        with self.assertRaises(FileExistsError):
            self.invoke()
        self.assertEqual(lock.read_text(), 'other owner')
        self.dispose.assert_not_called()

    def test_missing_resume_media_cannot_create_a_new_guest(self):
        self.invoke('--keep-images')
        (self.directory / 'fixture.vhd').unlink()
        self.boot.reset_mock()
        self.dispose.reset_mock()
        with self.assertRaisesRegex(ValueError, 'needed for resume are missing'):
            self.invoke()
        self.boot.assert_not_called()
        self.dispose.assert_not_called()

    def test_rejected_fixture_mismatch_preserves_a_retained_run(self):
        self.invoke('--keep-images')
        self.boot.reset_mock()
        self.dispose.reset_mock()
        wrong = self.root / 'different-input.vhd'
        with mock.patch.object(lab, 'fixture_digest', return_value=b'\x34' * 32):
            with self.assertRaisesRegex(ValueError, 'differs from this run'):
                self.invoke('--fixture', str(wrong))
        self.assertTrue(all((self.directory / name).exists() for name in lab.NAMED_IMAGES))
        self.boot.assert_not_called()
        self.dispose.assert_not_called()
        self.assertEqual(json.loads((self.directory / 'images-cleanup.json').read_text())['policy'], 'keep-images')

    def test_shared_installer_images_are_retained(self):
        self.invoke(named=False)
        self.dispose.assert_not_called()
        self.stopped.assert_not_called()
        self.assertEqual(self.system.read_bytes(), b'shared input')
        self.assertEqual(self.firmware.read_bytes(), b'shared input')

    def test_failed_launch_without_callback_stays_never_started(self):
        self.boot.side_effect = OSError('mock Popen failed')
        with self.assertRaisesRegex(OSError, 'mock Popen failed'):
            self.invoke()
        self.stopped.assert_called_once_with(self.directory, never_started=True)
        self.stop.assert_not_called()
        self.assertFalse((self.directory / 'fixture.vhd').exists())

    def test_result_write_error_does_not_prevent_safe_image_cleanup(self):
        original_write = Path.write_text

        def write(path, *args, **kwargs):
            if path.name == 'read-only-result.json':
                raise OSError('mock result volume full')
            return original_write(path, *args, **kwargs)

        with mock.patch.object(Path, 'write_text', write):
            self.invoke()
        self.assertFalse((self.directory / 'fixture.vhd').exists())
        self.assertEqual(json.loads((self.directory / 'images-cleanup.json').read_text())['status'], 'complete')

    def test_monitor_record_failure_tracks_and_stops_exact_spawned_process(self):
        self.directory.mkdir(parents=True)
        (self.directory / 'driver-test.qcow2').write_bytes(b'fake overlay')
        process = mock.Mock(pid=123)
        process.poll.return_value = None
        process.wait.return_value = 0
        process.terminate.side_effect = lambda: setattr(process.poll, 'return_value', 0)
        callback = mock.Mock(side_effect=lambda guest: self.events.append(('started', guest)))
        original_write = Path.write_text

        def write(path, *args, **kwargs):
            if path.name == 'monitor.json':
                self.events.append(('record', path))
                raise OSError('mock monitor write failed')
            return original_write(path, *args, **kwargs)

        with mock.patch.object(lab.subprocess, 'Popen', return_value=process), mock.patch.object(lab.socket, 'socket') as sock, mock.patch.object(Path, 'write_text', write):
            sock.return_value.__enter__.return_value.getsockname.return_value = ('127.0.0.1', 12345)
            with self.assertRaisesRegex(OSError, 'mock monitor write failed'):
                ORIGINAL_BOOT('Mount', 'whpx', self.directory, on_started=callback)
        callback.assert_called_once_with(process)
        self.assertEqual([event[0] for event in self.events], ['started', 'record'])
        process.terminate.assert_called_once_with()
        process.kill.assert_not_called()

    def test_start_callback_interrupt_also_stops_exact_spawned_process(self):
        self.directory.mkdir(parents=True)
        (self.directory / 'driver-test.qcow2').write_bytes(b'fake overlay')
        process = mock.Mock(pid=123)
        process.poll.return_value = None
        process.wait.return_value = 0
        process.terminate.side_effect = lambda: setattr(process.poll, 'return_value', 0)
        with mock.patch.object(lab.subprocess, 'Popen', return_value=process), mock.patch.object(lab.socket, 'socket') as sock:
            sock.return_value.__enter__.return_value.getsockname.return_value = ('127.0.0.1', 12345)
            with self.assertRaises(KeyboardInterrupt):
                ORIGINAL_BOOT('Mount', 'whpx', self.directory, on_started=mock.Mock(side_effect=KeyboardInterrupt))
        process.terminate.assert_called_once_with()
        self.assertFalse((self.directory / 'monitor.json').exists())


if __name__ == '__main__':
    unittest.main()
