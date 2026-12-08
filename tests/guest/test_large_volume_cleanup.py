import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import qemu_lab as lab
import qemu_large_volume as large


class LargeVolumeCleanupTests(unittest.TestCase):
    def setUp(self):
        self.lab = Path(self.enterContext(tempfile.TemporaryDirectory()))
        self.enterContext(patch.object(lab, 'LAB', self.lab))
        self.runs = self.lab / 'large-runs'

    def start(self, **options):
        settings = dict(readonly_copy=None, check_512n=True, keep_images=False)
        settings.update(options)
        large.windows('check', self.lab, 8*1024**3, 'Ubuntu', **settings)

    @staticmethod
    def create_images(directory, package, size, distro, readonly_copy, boot):
        if readonly_copy:
            assert (directory.parent / readonly_copy / 'large.raw').read_bytes() == b'disk'
        image = 'readonly-test.qcow2' if readonly_copy else 'large.raw'
        for name in [image, 'updated.iso', 'spacer.raw', 'driver-test.qcow2', 'uefi-vars.fd']:
            (directory / name).write_bytes(b'disk')
        (directory / 'test.log').write_text('report')

    def test_combined_run_releases_backing_after_overlay_verification(self):
        with patch.object(large, 'run_guest', side_effect=self.create_images):
            self.start()
        for name in ['check', 'check-512n']:
            directory = self.runs / name
            report = json.loads((directory / 'image-cleanup.json').read_text())
            self.assertEqual((report['deleted_count'], report['remaining_count']), (5, 0))
            self.assertEqual((directory / 'test.log').read_text(), 'report')

    def test_failed_overlay_preserves_external_input(self):
        source = self.runs / 'external' / 'large.raw'
        source.parent.mkdir(parents=True)
        source.write_bytes(b'disk')

        def fail(*args):
            self.create_images(*args)
            raise RuntimeError('simulated check failure')

        with patch.object(large, 'run_guest', side_effect=fail):
            with self.assertRaisesRegex(RuntimeError, 'simulated check failure'):
                self.start(readonly_copy='external', check_512n=False)
        self.assertEqual(source.read_bytes(), b'disk')
        self.assertFalse((self.runs / 'check' / 'readonly-test.qcow2').exists())

    def test_retains_backing_while_child_shutdown_unknown(self):
        def stopped(directory, *args, **kwargs):
            return directory.name != 'check-512n'

        with patch.object(large, 'run_guest', side_effect=self.create_images), \
                patch('lab_artifacts.stop_owned_guest', side_effect=stopped):
            with self.assertRaises(large.GuestShutdownUnconfirmed):
                self.start()
        self.assertTrue((self.runs / 'check' / 'large.raw').is_file())
        self.assertTrue((self.runs / 'check-512n' / 'readonly-test.qcow2').is_file())

    def test_explicit_retention(self):
        with patch.object(large, 'run_guest', side_effect=self.create_images):
            self.start(keep_images=True)
        self.assertTrue((self.runs / 'check' / 'large.raw').is_file())
        self.assertTrue((self.runs / 'check-512n' / 'readonly-test.qcow2').is_file())

    def test_failed_process_launch_releases_images(self):
        def boot_once(directory, package, size, distro, readonly_copy, boot):
            self.create_images(directory, package, size, distro, readonly_copy, boot)
            boot('Mount')

        with patch.object(large, 'run_guest', side_effect=boot_once), \
                patch('qemu_lab.boot', side_effect=FileNotFoundError('missing QEMU')):
            with self.assertRaisesRegex(FileNotFoundError, 'missing QEMU'):
                self.start(check_512n=False)
        report = json.loads((self.runs / 'check' / 'image-cleanup.json').read_text())
        self.assertEqual(report['deleted_count'], 5)


if __name__ == '__main__':
    unittest.main()
