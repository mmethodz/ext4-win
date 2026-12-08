"""Tiny-file lifecycle tests; never launch a guest or create real disk images."""
import hashlib
import importlib
import json
import os
from pathlib import Path
import sys
import shutil
import tempfile
import unittest
from unittest.mock import patch
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).parent/'guest'))
import image_lifecycle as lifecycle

OWNED = ('fixture.vhd', 'driver-test.qcow2', 'updated.iso')
PAYLOAD = b'tiny owned capture\n'


class ImageLifecycleTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name).resolve()
        self.addCleanup(self.temporary.cleanup)
        self.registered = self.root/'registered'
        registry = patch.object(lifecycle, 'REGISTERED_HANDOFF_ROOTS', {'indexed': self.registered,
            'qemu_indexed_unlink': self.root/'indexed-runs'})
        registry.start()
        self.addCleanup(registry.stop)

    def populate(self, directory, names=OWNED):
        for name in names:
            (directory/name).write_bytes(PAYLOAD)
        (directory/'serial.log').write_text('small diagnostic')

    def handoff(self, name='run', keep=False):
        directory = self.registered/name
        with lifecycle.fresh_image_run(directory, OWNED, producer='indexed',
                handoff=('fixture.vhd',), keep_images=keep) as images:
            self.populate(directory)
            images.fingerprints['fixture.vhd'] = dict(sha256=hashlib.sha256(PAYLOAD).hexdigest())
        return directory

    def test_completed_run_deletes_only_owned_images(self):
        source = self.root/'shared.vhd'; source.write_bytes(b'input')
        directory = self.root/'done'
        with lifecycle.fresh_image_run(directory, OWNED, producer='refusal'):
            self.populate(directory)
            (directory/'unowned.raw').write_bytes(b'not ours')
            lock = directory/('runner.lock' if os.name == 'nt' else 'runner-linux.lock')
            self.assertTrue(lock.exists())
            if os.name == 'nt': self.assertEqual(lock.read_text(), str(os.getpid()))
            else: self.assertEqual(json.loads(lock.read_text())['pid_namespace'], 'linux')
        self.assertTrue(source.exists())
        self.assertTrue((directory/'unowned.raw').exists())
        self.assertTrue((directory/'serial.log').exists())
        self.assertFalse(any((directory/name).exists() for name in OWNED))
        self.assertFalse(lock.exists())
        self.assertEqual(json.loads((directory/'image-cleanup.json').read_text())['deleted_count'], 3)

    def test_preexisting_run_is_not_enrolled(self):
        directory = self.root/'existing'; directory.mkdir()
        self.populate(directory)
        with self.assertRaises(FileExistsError):
            with lifecycle.fresh_image_run(directory, OWNED, producer='refusal'):
                self.fail('An existing run must not become cleanup-owned')
        self.assertTrue(all((directory/name).exists() for name in OWNED))

    def test_failed_preboot_run_discards_partial_images(self):
        directory = self.root/'failure'
        with self.assertRaisesRegex(ValueError, 'stage failed'):
            with lifecycle.fresh_image_run(directory, OWNED, producer='refusal'):
                self.populate(directory)
                raise ValueError('stage failed')
        report = json.loads((directory/'image-cleanup.json').read_text())
        self.assertEqual((report['outcome'], report['deleted_count']), ('failed', 3))

    def test_failed_exited_guest_discards_images(self):
        directory = self.root/'exited'
        with patch.object(lifecycle, 'run_guest_stopped', return_value=True) as stopped:
            with self.assertRaisesRegex(ValueError, 'guest failed'):
                with lifecycle.fresh_image_run(directory, OWNED, producer='trace', handoff=('fixture.vhd',)) as images:
                    self.populate(directory); images.guest_launch()
                    raise ValueError('guest failed')
        stopped.assert_called_once_with(directory, never_started=False)
        self.assertFalse(any((directory/name).exists() for name in OWNED))

    def test_live_or_unknown_guest_retains_images(self):
        directory = self.root/'live'
        with patch.object(lifecycle, 'run_guest_stopped', return_value=False):
            with lifecycle.fresh_image_run(directory, OWNED, producer='trace', handoff=('fixture.vhd',)) as images:
                self.populate(directory); images.guest_launch()
        self.assertTrue(all((directory/name).exists() for name in OWNED))
        self.assertFalse((directory/'image-handoff.json').exists())
        self.assertEqual(json.loads((directory/'image-cleanup.json').read_text())['policy'], 'retain-live-or-unknown-guest')

    def test_successful_handoff_retains_only_capture(self):
        directory = self.handoff()
        self.assertTrue((directory/'fixture.vhd').exists())
        self.assertFalse((directory/'driver-test.qcow2').exists())
        report = json.loads((directory/'image-cleanup.json').read_text())
        self.assertEqual((report['policy'], report['remaining_count']), ('handoff', 1))
        self.assertEqual(report['handoff'][0]['name'], 'fixture.vhd')

    def test_last_consumer_deletes_owned_capture_on_success_or_failure(self):
        for failure in (False, True):
            with self.subTest(failure=failure):
                directory = self.handoff(str(failure))
                source = directory/'fixture.vhd'
                if failure:
                    with self.assertRaisesRegex(ValueError, 'oracle failed'):
                        with lifecycle.consume_image_handoff(source, 'indexed') as data:
                            self.assertEqual(data, PAYLOAD)
                            raise ValueError('oracle failed')
                else:
                    with lifecycle.consume_image_handoff(source, 'indexed') as data:
                        self.assertEqual(data, PAYLOAD)
                        marker = json.loads((directory/'image-consumer.lock').read_text())
                        self.assertEqual(marker['pid_namespace'], 'windows' if os.name == 'nt' else 'linux')
                self.assertFalse(source.exists())
                self.assertTrue((directory/'serial.log').exists())
                self.assertFalse((directory/'image-consumer.lock').exists())
                self.assertTrue(json.loads((directory/'image-consumption.json').read_text())['handoff_consumed'])

    def test_keep_images_propagates_through_consumer(self):
        directory = self.handoff(keep=True)
        with lifecycle.consume_image_handoff(directory/'fixture.vhd', 'indexed'):
            pass
        self.assertTrue(all((directory/name).exists() for name in OWNED))
        report = json.loads((directory/'image-consumption.json').read_text())
        self.assertEqual(report['policy'], 'keep-images')

    def test_keep_images_preserves_failed_run(self):
        directory = self.root/'kept-failure'
        with self.assertRaisesRegex(ValueError, 'keep diagnostics'):
            with lifecycle.fresh_image_run(directory, OWNED, producer='refusal', keep_images=True):
                self.populate(directory)
                raise ValueError('keep diagnostics')
        self.assertTrue(all((directory/name).exists() for name in OWNED))

    def test_linux_pid_never_uses_windows_runner_lock(self):
        directory = self.registered/'linux'
        with patch.object(lifecycle, 'os', SimpleNamespace(name='posix', getpid=lambda: 456)):
            with lifecycle.fresh_image_run(directory, OWNED, producer='indexed', handoff=('fixture.vhd',)) as images:
                self.populate(directory)
                images.fingerprints['fixture.vhd'] = dict(sha256=hashlib.sha256(PAYLOAD).hexdigest())
                self.assertFalse((directory/'runner.lock').exists())
                marker = json.loads((directory/'runner-linux.lock').read_text())
                self.assertEqual(marker, dict(pid=456, pid_namespace='linux'))
            with lifecycle.consume_image_handoff(directory/'fixture.vhd', 'indexed'):
                self.assertFalse((directory/'runner.lock').exists())
                marker = json.loads((directory/'image-consumer.lock').read_text())
                self.assertEqual(marker, dict(pid=456, pid_namespace='linux'))

    def test_arbitrary_input_and_wrong_producer_are_retained(self):
        source = self.root/'input.vhd'; source.write_bytes(PAYLOAD)
        with lifecycle.consume_image_handoff(source, 'indexed'):
            pass
        self.assertTrue(source.exists())
        directory = self.handoff()
        with lifecycle.consume_image_handoff(directory/'fixture.vhd', 'another-producer'):
            pass
        self.assertTrue((directory/'fixture.vhd').exists())

    def test_exported_capture_and_receipt_are_not_consumed(self):
        directory = self.handoff()
        exported = self.root/'exported'; exported.mkdir()
        for name in ('fixture.vhd', 'image-handoff.json'):
            shutil.copyfile(directory/name, exported/name)
        with lifecycle.consume_image_handoff(exported/'fixture.vhd', 'indexed') as data:
            self.assertEqual(data, PAYLOAD)
        self.assertEqual((exported/'fixture.vhd').read_bytes(), PAYLOAD)
        self.assertFalse((exported/'image-consumption.json').exists())
        self.assertFalse((exported/'image-consumer.lock').exists())

    def test_producer_lock_prevents_consumption(self):
        directory = self.handoff()
        (directory/'runner.lock').write_text('123')
        with self.assertRaisesRegex(ValueError, 'ownership is still active'):
            with lifecycle.consume_image_handoff(directory/'fixture.vhd', 'indexed'):
                self.fail('An active producer must retain the capture')
        self.assertTrue((directory/'fixture.vhd').exists())

    def test_indexed_verifier_is_the_registered_last_consumer(self):
        indexed = importlib.import_module('indexed_unlink')
        directory = self.root/'indexed-runs'/'verified'
        with lifecycle.fresh_image_run(directory, OWNED, producer='qemu_indexed_unlink', handoff=('fixture.vhd',)) as images:
            self.populate(directory)
            images.fingerprints['fixture.vhd'] = dict(sha256=hashlib.sha256(PAYLOAD).hexdigest())
        with patch.object(indexed, '_verify_source') as oracle:
            indexed.verify(directory/'fixture.vhd')
        oracle.assert_called_once_with(directory/'fixture.vhd', PAYLOAD, True)
        self.assertFalse((directory/'fixture.vhd').exists())

    def test_changed_handoff_is_retained_before_and_during_consumption(self):
        directory = self.handoff('before')
        source = directory/'fixture.vhd'; source.write_bytes(b'changed input')
        with self.assertRaisesRegex(ValueError, 'does not match'):
            with lifecycle.consume_image_handoff(source, 'indexed'):
                self.fail('Changed capture must not be consumed')
        self.assertTrue(source.exists())
        directory = self.handoff('during'); source = directory/'fixture.vhd'
        with self.assertRaisesRegex(ValueError, 'changed during'):
            with lifecycle.consume_image_handoff(source, 'indexed'):
                source.write_bytes(b'replaced after reading')
        self.assertTrue(source.exists())

    def test_runner_handoff_and_terminal_refusal_policies(self):
        cases = [('qemu_write_trace', 'record', '_record', ('before.vhd', 'fixture.vhd')),
                 ('qemu_namespace_trace', 'record', '_record', ('before.vhd', 'fixture.vhd')),
                 ('qemu_active_journal', 'run', '_run', ('active-journal.vhd',))]
        for name, public, private, retained in cases:
            with self.subTest(runner=name):
                module = importlib.import_module(name)
                directory = self.root/name
                def work(path, *args):
                    self.populate(path, module.OWNED_IMAGES)
                    args[-1].guest_launch()
                with patch.object(module, private, side_effect=work), patch.object(lifecycle, 'run_guest_stopped', return_value=True):
                    getattr(module, public)(directory, self.root/'input.vhd')
                self.assertEqual({name for name in module.OWNED_IMAGES if (directory/name).exists()}, set(retained))
        indexed = importlib.import_module('qemu_indexed_unlink')
        for refusal in (False, True):
            with self.subTest(indexed_refusal=refusal):
                def work(directory, package, expected, reject, images):
                    self.populate(directory, indexed.OWNED_IMAGES)
                    images.guest_launch()
                with patch.object(indexed.lab, 'LAB', self.root), patch.object(indexed, '_record', side_effect=work), \
                        patch.object(lifecycle, 'run_guest_stopped', return_value=True):
                    indexed.record('case-'+str(refusal).lower(), self.root/'package', None, refusal)
                directory = self.root/'indexed-runs'/('case-'+str(refusal).lower())
                self.assertEqual((directory/'fixture.vhd').exists(), not refusal)
        atomic = importlib.import_module('qemu_atomic_refusal')
        def atomic_work(directory, crash, images):
            self.populate(directory, atomic.OWNED_IMAGES)
            images.guest_launch()
        with patch.object(atomic.lab, 'LAB', self.root), patch.object(atomic, '_verify', side_effect=atomic_work), \
                patch.object(lifecycle, 'run_guest_stopped', return_value=True):
            atomic.verify('atomic', None)
        directory = self.root/'atomicity-runs'/'atomic'
        self.assertFalse(any((directory/name).exists() for name in atomic.OWNED_IMAGES))


if __name__ == '__main__':
    unittest.main()
