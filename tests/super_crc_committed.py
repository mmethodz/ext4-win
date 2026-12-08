"""Bounded stock-JBD2 committed create with CRC-neutral primary-sector activation.

No production changes. All images live in a unique build directory and are
deleted in finally; retain only the small report and tool output.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess

from journal_replay import crc32c
from super_crc_neutral import neutral

BS, SB = 4096, 1024
DATA = b'JBD2 replayed a real committed create through an unchanged checksum sector.\n' * 40


def dirty_neutral(old, candidate):
    candidate = bytearray(candidate)
    struct.pack_into('<I', candidate, 96, struct.unpack_from('<I', candidate, 96)[0] | 4)
    return neutral(old, candidate)


def experiment(directory):
    root = Path(__file__).resolve().parents[1]
    directory = directory.resolve()
    if root / 'build' not in directory.parents or directory.exists():
        raise ValueError('Choose a fresh run directory below this checkout build directory')
    directory.mkdir(parents=True)
    artifacts = []
    log = []
    report = dict(result='incomplete', scope='Stock debugfs committed create and stock Linux replay; no Windows driver or device atomicity claim')

    def run(command, allow=()):
        result = subprocess.run([str(x) for x in command], stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT)
        output = result.stdout.decode(errors='replace')
        log.append('$ ' + ' '.join(map(str, command)) + '\n' + output)
        if result.returncode not in (0, *allow) or 'Fix?' in output or 'WARNING' in output:
            raise ValueError(output)
        return result.stdout

    def debug(image, command):
        result = subprocess.run(['debugfs', '-R', command, str(image)], stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, check=True)
        log.append('$ debugfs -R ' + command + '\n' + result.stderr.decode(errors='replace') + result.stdout.decode(errors='replace'))
        return result.stdout

    mount = directory / 'mnt'
    mounted = False
    try:
        base, after, crash, control = [directory / name for name in ('base.raw', 'after.raw', 'crash.raw', 'clean-control.raw')]
        payload, commands = directory / 'transaction.blocks', directory / 'journal.commands'
        seed = directory / 'create.contents'
        artifacts.extend((base, after, crash, control, payload, commands, seed))
        with base.open('xb') as stream:
            stream.truncate(32 * 1024**2)
        run(['mke2fs', '-q', '-F', '-t', 'ext4', '-b', '4096', '-I', '256', '-O',
             '64bit,extent,metadata_csum,^orphan_file,^metadata_csum_seed', '-E',
             'lazy_itable_init=0,lazy_journal_init=0', '-M', '/scratch/ext4-test', '-L', 'CRC_NEUTRAL', base])
        run(['e2fsck', '-fn', base])
        original = base.read_bytes()
        old_sb = original[SB:SB + 1024]
        shutil.copyfile(base, after)
        seed.write_bytes(DATA)
        run(['debugfs', '-w', '-R', f'write "{seed}" /committed-create.txt', after])
        run(['debugfs', '-w', '-R', 'sif /committed-create.txt uid 1000', after])
        run(['debugfs', '-w', '-R', 'sif /committed-create.txt gid 1000', after])
        run(['debugfs', '-w', '-R', 'sif /committed-create.txt mode 0100640', after])
        run(['e2fsck', '-fn', after])
        if debug(after, 'cat /committed-create.txt') != DATA:
            raise ValueError('Stock tooling failed to create the reference file')
        reference = bytearray(after.read_bytes())
        reference[SB:SB + 1024] = dirty_neutral(old_sb, reference[SB:SB + 1024])
        changes = [block for block in range(len(original) // BS)
                   if reference[block * BS:(block + 1) * BS] != original[block * BS:(block + 1) * BS]]
        journal = [int(x) for x in debug(base, 'blocks <8>').split()]
        if 0 not in changes or set(changes) & set(journal) or len(changes) > 16:
            raise ValueError('Unexpected bounded create transaction layout')
        payload.write_bytes(b''.join(reference[home * BS:(home + 1) * BS] for home in changes))
        shutil.copyfile(base, crash)
        commands.write_text('journal_open -c -v 3\njournal_write -b ' + ','.join(map(str, changes)) +
                            f' "{payload}"\njournal_close\n')
        run(['debugfs', '-w', '-f', commands, crash])
        candidate = dirty_neutral(old_sb, old_sb)
        # Build the crash input from the untouched clean base plus the actual
        # stock-written journal. Then activate using only the first sector.
        logged = crash.read_bytes()
        shutil.copyfile(base, crash)
        with crash.open('r+b') as stream:
            for home in journal:
                stream.seek(home * BS)
                stream.write(logged[home * BS:(home + 1) * BS])
            stream.seek(SB)
            stream.write(candidate[:512])
            stream.flush()
            os.fsync(stream.fileno())
        disk = crash.read_bytes()
        if disk[SB + 512:SB + 1024] != old_sb[512:]:
            raise ValueError('Activation modified the checksum sector')
        if crc32c(disk[SB:SB + 1020]) != struct.unpack_from('<I', disk, SB + 1020)[0]:
            raise ValueError('Activated on-disk primary is invalid')
        if any(disk[home * BS:(home + 1) * BS] != original[home * BS:(home + 1) * BS]
               for home in changes if home):
            raise ValueError('A home metadata block was checkpointed before Linux replay')
        records = []
        for home in journal:
            magic, kind, sequence = struct.unpack_from('>III', disk, home * BS)
            if magic == 0xc03b3998:
                records.append(dict(block=home, type=kind, sequence=sequence))
        if not any(row['type'] == 1 for row in records) or not any(row['type'] == 2 for row in records):
            raise ValueError('Missing actual descriptor or committed journal record')
        report.update(changed_home_blocks=changes, journal_records=records,
                      primary_checksum=hex(struct.unpack_from('<I', old_sb, 1020)[0]),
                      old_primary_sha256=hashlib.sha256(old_sb).hexdigest(),
                      activated_primary_sha256=hashlib.sha256(candidate).hexdigest(),
                      activated_second_half_unchanged=True, home_blocks_uncheckpointed=True,
                      committed_input_sha256=hashlib.sha256(disk).hexdigest())
        # Read through debugfs before recovery: committed create must be absent.
        if b'committed-create.txt' in debug(crash, 'ls -l /'):
            raise ValueError('Created name was visible before journal replay')
        mount.mkdir()
        # Negative control: identical committed journal, original clean primary.
        # Linux must not treat a nonempty log as its own recovery request.
        shutil.copyfile(crash, control)
        with control.open('r+b') as stream:
            stream.seek(SB)
            stream.write(old_sb[:512])
        run(['mount', '-t', 'ext4', '-o', 'loop,rw,nodev,nosuid,noexec', control, mount])
        mounted = True
        if (mount / 'committed-create.txt').exists():
            raise ValueError('Linux unexpectedly replayed a journal with RECOVER clear')
        run(['umount', mount])
        mounted = False
        run(['e2fsck', '-fn', control])
        report['clean_primary_control_log_ignored'] = True
        run(['mount', '-t', 'ext4', '-o', 'loop,rw,nodev,nosuid,noexec', crash, mount])
        mounted = True
        created = mount / 'committed-create.txt'
        info = created.stat()
        if created.read_bytes() != DATA or (info.st_uid, info.st_gid, info.st_mode & 0o777) != (1000, 1000, 0o640):
            raise ValueError('Linux did not replay the committed contents and inode fields')
        with (mount / 'linux-after-replay.txt').open('xb') as stream:
            stream.write(b'stock Linux recovered and continued writing\n')
            stream.flush()
            os.fsync(stream.fileno())
        run(['umount', mount])
        mounted = False
        run(['e2fsck', '-fn', crash])
        report.update(result='pass', created_bytes=len(DATA), replayed_uid=1000, replayed_gid=1000,
                      replayed_mode='0640', linux_followup_write='pass', strict_fsck='pass',
                      recovered_image_sha256=hashlib.sha256(crash.read_bytes()).hexdigest())
        print('Committed native-standard journal create replayed through CRC-neutral primary; Linux contents, ownership, follow-up write and strict fsck passed.')
    except BaseException as error:
        report.update(result='fail', error=str(error))
        raise
    finally:
        if mounted:
            subprocess.run(['umount', str(mount)], check=True)
        for artifact in artifacts:
            artifact.unlink(missing_ok=True)
        if mount.exists():
            mount.rmdir()
        report['large_artifacts_removed'] = True
        (directory / 'report.json').write_text(json.dumps(report, indent=2))
        (directory / 'tools.log').write_text('\n'.join(log))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory', type=Path)
    args = parser.parse_args()
    if os.name == 'nt' or os.geteuid() != 0:
        parser.error('Run in an isolated Linux mount namespace as root')
    experiment(args.directory)
