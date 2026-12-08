"""Recover a generated cold-boot input using actual compiled source, no driver.

This optional baseline uses host buffer adapters. The separate Windows guest
handoff is the mounted-driver evidence. Input remains an ordinary caller-owned
image; the boot runner disposes only its explicit generated recovered output.
"""
import argparse
import ctypes as C
import hashlib
import json
from pathlib import Path

from build_lab_recovery_host import compiled
from check_lab_recovery import native, configured


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('media', type=Path)
    args = parser.parse_args()
    media = args.media.resolve(strict=True)
    fixture = media / 'fixture-final'
    target = fixture / 'source-recovered.raw'
    if target.exists(): parser.error('Refusing to overwrite an existing recovered image')
    row = json.loads((fixture / 'inputs.json').read_text())['kernel-matched']
    original = (fixture / 'kernel-matched-crash.raw').read_bytes()
    if hashlib.sha256(original).hexdigest() != row['sha256']: raise ValueError('Generated input changed')
    dll = C.WinDLL(str(compiled(media / 'host-recovery', '0c3f6db2-e520-4a63-8fbd-b036f08bd521')))
    status, image, _, stats = native(configured(dll), original, row)
    if status: raise ValueError(f'Native source replay failed {status:#x}: {stats}')
    with target.open('xb') as stream: stream.write(image)
    (fixture / 'host-recovery.json').write_text(json.dumps(dict(scope=__doc__, status=status,
        stats=stats, input_sha256=row['sha256'], output_sha256=hashlib.sha256(image).hexdigest()), indent=2))


if __name__ == '__main__': main()
