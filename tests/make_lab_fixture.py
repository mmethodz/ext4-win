"""Label a generated fixture copy for the UUID-bound checksummed 512n lab build.

Run on Linux after tests/make_fixture.py. Only regular, generated fixed VHDs
below this checkout's build directory are accepted. The source stays unchanged.
The output remains a test input until its last dependent guest/oracle check.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import stat
import struct
import subprocess
import tempfile
import uuid

ROOT = Path(__file__).resolve().parents[1]
BUILD = ROOT / 'build'
PARTITION = 1024**2
LENGTH = 64 * PARTITION
VHD_BYTES = 69632512
LABEL = 'EXT4LAB512N_TEST'


def build_path(path):
    path = path.resolve()
    if BUILD.resolve() not in path.parents:
        raise ValueError('Lab fixture paths must stay below this checkout build directory')
    return path


def prepare(source, destination, report=None):
    source, destination = build_path(source), build_path(destination)
    report = build_path(report or destination.with_suffix('.json'))
    if source == destination or report in (source, destination):
        raise ValueError('Source, output fixture and report must be different paths')
    if destination.exists() or report.exists():
        raise FileExistsError('Choose fresh output fixture and report paths')
    if not stat.S_ISREG(source.stat().st_mode) or source.suffix.lower() != '.vhd' or source.stat().st_size != VHD_BYTES:
        raise ValueError('Expected the generated 64 MiB fixed VHD from tests/make_fixture.py')
    for program in ('e2label', 'e2fsck', 'debugfs'):
        if not shutil.which(program):
            raise RuntimeError(f'Missing fixture preparation tool: {program}')
    raw = source.read_bytes()
    sb = raw[PARTITION + 1024:PARTITION + 2048]
    if struct.unpack_from('<H', sb, 56)[0] != 0xef53 or not struct.unpack_from('<I', sb, 100)[0] & 0x400:
        raise ValueError('Expected a checksummed ext4 fixture')
    state, = struct.unpack_from('<H', sb, 58)
    if not state & 1 or state & 2 or struct.unpack_from('<I', sb, 96)[0] & 4 or struct.unpack_from('<I', sb, 232)[0]:
        raise ValueError('Expected a clean generated fixture, not a recovery input')
    original_uuid = sb[104:120]
    destination.parent.mkdir(parents=True, exist_ok=True)
    report.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='prepare-lab-', dir=destination.parent) as temp:
        fs = Path(temp) / 'label.raw'
        fs.write_bytes(raw[PARTITION:PARTITION + LENGTH])
        marker = subprocess.run(['debugfs', '-R', 'cat /ext4-win-fixture', str(fs)],
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True)
        if marker.stdout != b'ext4-win-test-v1\n':
            raise ValueError('The source is not the generated ext4-win fixture')
        subprocess.run(['e2label', str(fs), LABEL], check=True)
        check = subprocess.run(['e2fsck', '-fn', str(fs)], stdout=subprocess.PIPE,
                               stderr=subprocess.STDOUT, text=True)
        if check.returncode or 'Fix?' in check.stdout or 'WARNING' in check.stdout:
            raise ValueError(check.stdout)
        updated = fs.read_bytes()
        if updated[1024 + 104:1024 + 120] != original_uuid or updated[1024 + 120:1024 + 136] != LABEL.encode():
            raise ValueError('Lab labeling changed the UUID or did not preserve the full label')
    source_digest = hashlib.sha256(raw).hexdigest()
    with source.open('rb') as unchanged:
        if hashlib.file_digest(unchanged, 'sha256').hexdigest() != source_digest:
            raise ValueError('Source fixture changed during preparation')
    digest = hashlib.sha256()
    for data in (raw[:PARTITION], updated, raw[PARTITION + LENGTH:]):
        digest.update(data)
    receipt = dict(source=source.relative_to(ROOT).as_posix(), destination=destination.relative_to(ROOT).as_posix(),
                   uuid=str(uuid.UUID(bytes=original_uuid)), label=LABEL, source_sha256=source_digest,
                   destination_sha256=digest.hexdigest(), e2fsck='-fn exit0',
                   source_unchanged=True)
    made_image = made_report = False
    try:
        with destination.open('xb') as output:
            made_image = True
            for data in (raw[:PARTITION], updated, raw[PARTITION + LENGTH:]):
                output.write(data)
        with report.open('x') as output:
            made_report = True
            json.dump(receipt, output, indent=2)
    except BaseException:
        if made_image:
            destination.unlink()
        if made_report:
            report.unlink()
        raise
    print(json.dumps(receipt, indent=2))
    return receipt


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('source', type=Path)
    parser.add_argument('destination', type=Path)
    parser.add_argument('--report', type=Path)
    args = parser.parse_args()
    if os.name == 'nt':
        parser.error('Run with Linux e2fsprogs; this is a development fixture helper only')
    prepare(args.source, args.destination, args.report)
