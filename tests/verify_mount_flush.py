"""Verify mount-time failed-flush captures independently with stock Linux."""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

CHECKS = []


def command(args):
    result = subprocess.run(args, capture_output=True)
    CHECKS.append({'command': [str(arg) for arg in args], 'exit_code': result.returncode,
                   'stdout': result.stdout.decode(errors='replace'), 'stderr': result.stderr.decode(errors='replace')})
    if result.returncode:
        raise RuntimeError(f'{args}: {result.returncode}\n{result.stdout.decode(errors="replace")}\n{result.stderr.decode(errors="replace")}')
    return result


def verify(folder):
    CHECKS.clear()
    report = json.loads((folder / 'admission.json').read_text())
    if not report.get('passed') or not report.get('failed_flush_operations'):
        raise ValueError('Missing successful failed-flush admission evidence')
    with tempfile.TemporaryDirectory() as temporary:
        work = Path(temporary)
        raw = work / 'capture.raw'
        with (folder / 'capture.vhd').open('rb') as source, raw.open('xb') as destination:
            source.seek(1024**2)
            for block in range(64):
                data = source.read(1024**2)
                if len(data) != 1024**2:
                    raise ValueError('Incomplete private capture')
                destination.write(data)
        import hashlib
        if hashlib.sha256(raw.read_bytes()).hexdigest() != report['after_sha256']:
            raise ValueError('Capture hash differs from the admission measurement')
        reference = work / 'e2fsprogs.raw'
        shutil.copyfile(raw, reference)
        replay = subprocess.run(['e2fsck', '-p', '-E', 'journal_only', str(reference)], capture_output=True)
        CHECKS.append({'command': ['e2fsck', '-p', '-E', 'journal_only', str(reference)], 'exit_code': replay.returncode,
                       'stdout': replay.stdout.decode(errors='replace'), 'stderr': replay.stderr.decode(errors='replace')})
        if replay.returncode not in (0, 1):
            raise RuntimeError(replay.stdout + replay.stderr)
        for name, expected in [('ext4-win-fixture', b'ext4-win-test-v1\n'), ('private/owner.txt', b'owner\n')]:
            contents = command(['debugfs', '-R', f'cat /{name}', str(reference)]).stdout
            if contents != expected:
                raise ValueError(f'e2fsprogs changed {name}')
        if report['dirty_input'] and command(['debugfs', '-R', 'cat /linux-renamed', str(reference)]).stdout != b'committed by Linux JBD2\n':
            raise ValueError('e2fsprogs did not recover the committed rename')
        command(['e2fsck', '-fn', str(reference)])
        kernel = work / 'kernel.raw'
        shutil.copyfile(raw, kernel)
        root = work / 'root'
        root.mkdir()
        command(['mount', '-t', 'ext4', '-o', 'loop,rw,nodev,nosuid,noexec', str(kernel), str(root)])
        try:
            if (root / 'ext4-win-fixture').read_bytes() != b'ext4-win-test-v1\n':
                raise ValueError('Fixture marker missing after Linux recovery')
            if (root / 'private/owner.txt').read_bytes() != b'owner\n':
                raise ValueError('Owner contents changed during mount refusal')
            if report['dirty_input'] and (root / 'linux-renamed').read_bytes() != b'committed by Linux JBD2\n':
                raise ValueError('Linux committed rename was not recovered')
            with (root / 'linux-after-flush-refusal').open('xb') as output:
                output.write(b'Linux wrote after Windows refused failed flushes\n')
                output.flush()
                os.fsync(output.fileno())
        finally:
            command(['umount', str(root)])
        command(['e2fsck', '-fn', str(kernel)])
    result = {'driver_sha256': report['driver_sha256'], 'dirty_input': report['dirty_input'],
              'device_flush_failures': report['failed_flush_operations'], 'changed_4k_blocks': report['changed_4k_blocks'],
              'e2fsprogs_journal_only': 'passed', 'linux_kernel_mount_write_unmount': 'passed',
              'strict_readonly_e2fsck': 'passed', 'kernel': os.uname().release, 'commands': CHECKS}
    (folder / 'linux-oracle.json').write_text(json.dumps(result, indent=2))
    print(f'{folder.name}: independent e2fsprogs journal replay and Linux kernel mount/write passed strict e2fsck -fn.')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('captures', nargs='+', type=Path)
    for folder in parser.parse_args().captures:
        verify(folder)
