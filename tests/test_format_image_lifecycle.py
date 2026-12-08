"""Check formatting-run disposal without starting a guest or creating an image."""
import json
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tests/guest'))
import qemu_format_lab as formatting


def options(**changes):
    values = dict(run_name='lifecycle-check', physical_sector_size=512, clean_only=False,
                  refuse_noncanonical=False, driver_sha256=None, prepare_only=False,
                  keep_images=False, accel='whpx')
    values.update(changes)
    return SimpleNamespace(**values)


class FormatLifecycleTests(unittest.TestCase):
    def setUp(self):
        # This temporary directory contains only JSON/text records, never images.
        self.temporary = tempfile.TemporaryDirectory(prefix='format-record-test-', dir=ROOT / 'tests')
        self.directory = Path(self.temporary.name).resolve()
        self.assertTrue(self.directory.is_relative_to(ROOT / 'tests'))
        self.addCleanup(self.temporary.cleanup)
        patcher = mock.patch.object(formatting.lab, 'LAB', self.directory)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_terminal_failure_records_default_disposal_without_resume(self):
        with mock.patch.object(formatting, 'prepare', side_effect=ValueError('simulated preparation failure')):
            with self.assertRaisesRegex(ValueError, 'simulated preparation failure'):
                formatting.run(options())
        run = self.directory / 'format-runs/lifecycle-check'
        report = json.loads((run / 'image-cleanup.json').read_text())
        self.assertEqual((report['policy'], report['outcome'], report['resumable']), ('dispose', 'failed', False))
        self.assertEqual(report['remaining_count'], 0)
        with self.assertRaisesRegex(ValueError, 'discarded its images'):
            formatting.run(options())

    def test_completed_run_keeps_proofs_and_disposes_images(self):
        run = self.directory / 'format-runs/lifecycle-check'
        run.mkdir(parents=True)
        (run / 'stage.txt').write_text('Complete')
        (run / 'proof.log').write_text('Independent Linux and GPT checks passed.\n')
        (run / 'configuration.json').write_text(json.dumps({
            'physical_sector_size': 512, 'clean_only': False, 'refuse_noncanonical': False,
            'driver_sha256': None}))
        formatting.run(options())
        report = json.loads((run / 'image-cleanup.json').read_text())
        self.assertEqual((report['policy'], report['outcome'], report['remaining_count']), ('dispose', 'completed', 0))
        self.assertTrue((run / 'proof.log').is_file())
        self.assertTrue((run / 'owned-images.json').is_file())

    def test_prepare_handoff_requires_explicit_keep_images_before_any_work(self):
        with mock.patch.object(formatting, 'prepare') as prepare:
            with self.assertRaisesRegex(ValueError, '--keep-images'):
                formatting.run(options(prepare_only=True))
        prepare.assert_not_called()
        self.assertFalse((self.directory / 'format-runs').exists())

    def test_prepare_handoff_is_retained_only_with_keep_images(self):
        with mock.patch.object(formatting, 'prepare'):
            formatting.run(options(prepare_only=True, keep_images=True))
        report = json.loads((self.directory / 'format-runs/lifecycle-check/image-cleanup.json').read_text())
        self.assertEqual((report['policy'], report['outcome'], report['resumable']), ('keep-images', 'prepared', True))

    def test_option_mismatch_never_takes_cleanup_ownership(self):
        run = self.directory / 'format-runs/lifecycle-check'
        run.mkdir(parents=True)
        (run / 'stage.txt').write_text('Return')
        (run / 'configuration.json').write_text(json.dumps({
            'physical_sector_size': 512, 'clean_only': False, 'refuse_noncanonical': False,
            'driver_sha256': None}))
        with mock.patch.object(formatting, 'dispose_run_images') as dispose:
            with self.assertRaisesRegex(ValueError, 'original format geometry'):
                formatting.run(options(physical_sector_size=4096))
        dispose.assert_not_called()
        self.assertFalse((run / 'image-cleanup.json').exists())
        self.assertEqual((run / 'stage.txt').read_text(), 'Return')

    def test_known_child_handle_can_stop_a_launch_without_monitor_metadata(self):
        child = mock.Mock()
        running = [True]
        child.poll.side_effect = lambda: None if running[0] else 0
        child.terminate.side_effect = lambda: running.__setitem__(0, False)
        with mock.patch.object(formatting, 'stop_owned_guest', return_value=False):
            self.assertTrue(formatting.finish_started_guests(self.directory, [child]))
        child.terminate.assert_called_once()
        child.wait.assert_called_once_with(timeout=30)


if __name__ == '__main__':
    unittest.main()
