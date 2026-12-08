"""Failure-path lifecycle checks; mocked QEMU/WSL, no live guest or device."""
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tests/guest'))
import qemu_linux_root_boot as runner


class Guest:
    pid = 123456789
    def __init__(self, mode): self.mode, self.returncode = mode, None
    def poll(self): return self.returncode
    def wait(self, timeout):
        if self.returncode is not None: return self.returncode
        if self.mode == 'success': self.returncode = 0; return 0
        raise subprocess.TimeoutExpired('mocked-qemu', timeout)
    def terminate(self):
        if self.mode == 'uncertain': raise OSError('simulated termination uncertainty')
        self.returncode = 1
    def kill(self): self.returncode = 1


class BootLifecycleTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(dir=ROOT / 'build', prefix='boot-unit-')
        self.media = Path(self.temp.name).resolve()
        self.assertEqual(self.media.parent, ROOT / 'build')
        self.addCleanup(self.temp.cleanup)
        self.source = self.media / 'test-input.raw'; self.source.write_bytes(b'generated mock image')
        for name in ('vmlinuz', 'initramfs.cpio.gz'): (self.media / name).write_bytes(name.encode())
        (self.media / 'media-provenance.json').write_text(json.dumps({
            'kernel_sha256': hashlib.sha256(b'vmlinuz').hexdigest(),
            'initramfs_sha256': hashlib.sha256(b'initramfs.cpio.gz').hexdigest()}))
        self.directory = self.media / 'baseline'

    def oracle(self, media, image, directory, windows, after):
        (directory / ('after-oracle.json' if after else 'before-oracle.json')).write_text('{"result":"pass"}')

    def launch(self, mode):
        def fake(command, **kwargs):
            (self.directory / 'serial.log').write_text(
                'EXT4_KERNEL release=6.8.0-149-generic pid=1\n'
                '/boot/vmlinuz-linux: OK\n/boot/initramfs-linux: OK\n'
                'EXT4_LINUX_IDENTITY ruid=1000 euid=1000 rgid=1000 egid=1000 supplementary_groups=0\n'
                'EXT4_COLD_BOOT_PASS pid=1 root=ext4 windows=0 bytes=3050\n')
            return Guest(mode)
        return fake

    def run_main(self, mode):
        args = ['qemu_linux_root_boot.py', '--media', str(self.media), '--source', str(self.source), '--run-name', 'baseline']
        with patch.object(sys, 'argv', args), patch.object(runner, 'oracle', self.oracle), \
             patch.object(runner.subprocess, 'Popen', self.launch(mode)):
            runner.main()

    def test_confirmed_exit_disposes_clone_and_lock(self):
        self.run_main('success')
        self.assertFalse((self.directory / 'cold-boot.raw').exists())
        self.assertFalse((self.directory / 'runner.lock').exists())
        self.assertTrue(self.source.exists())
        self.assertEqual(json.loads((self.directory / 'report.json').read_text())['result'], 'pass')

    def test_uncertain_exit_retains_image_and_owner_lock(self):
        with self.assertRaises(OSError): self.run_main('uncertain')
        self.assertTrue((self.directory / 'cold-boot.raw').exists())
        self.assertTrue((self.directory / 'runner.lock').exists())
        self.assertNotIn('cleanup', json.loads((self.directory / 'report.json').read_text()))

    def test_confirmed_timeout_disposes_image_after_exit(self):
        with self.assertRaises(subprocess.TimeoutExpired): self.run_main('timeout')
        self.assertFalse((self.directory / 'cold-boot.raw').exists())
        self.assertFalse((self.directory / 'runner.lock').exists())

    def test_concurrent_owner_cannot_delete_first_image(self):
        self.directory.mkdir()
        image = self.directory / 'cold-boot.raw'; image.write_bytes(b'first owner')
        (self.directory / 'runner.lock').write_text('first owner')
        with self.assertRaises(FileExistsError): self.run_main('success')
        self.assertEqual(image.read_bytes(), b'first owner')

    def test_changed_media_refuses_launch_and_keeps_source(self):
        (self.media / 'vmlinuz').write_bytes(b'changed')
        with self.assertRaisesRegex(ValueError, 'External boot media changed'):
            self.run_main('success')
        self.assertTrue(self.source.exists())
        self.assertFalse((self.directory / 'cold-boot.raw').exists())
        self.assertFalse((self.directory / 'runner.lock').exists())


if __name__ == '__main__': unittest.main(verbosity=2)
