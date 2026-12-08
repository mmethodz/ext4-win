"""Independent generated-image Linux -> compiled Windows -> Linux oracle.

Research-only UUID-bound noncanonical string padding. The actual scanner,
recovery callbacks/recount and canonicalizer run in a Windows host DLL. Lower
storage is a sequential complete-512-byte-sector/flush model, not a VM driver,
Cache Manager, reordered cache, torn-sector or physical-device qualification.
All run-owned images are removed in finally, including on failure.
"""
import argparse
import ctypes as C
import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import uuid

from build_lab_recovery_host import ROOT, compiled
from journal_replay import crc32c

BS, SB = 4096, 1024
I32, U32, U64, PTR = C.c_int32, C.c_uint32, C.c_uint64, C.c_void_p


def linux_path(path):
    value = str(path.resolve()).replace('\\', '/')
    return '/mnt/' + value[0].lower() + value[2:]


def linux(step, directory, identity):
    subprocess.run(['wsl.exe', '-d', 'Ubuntu', '-u', 'root', '--', 'unshare', '--mount',
                    '--propagation', 'private', 'python3', linux_path(ROOT / 'tests/lab_recovery_linux.py'),
                    step, linux_path(directory), '--uuid', str(identity)], check=True, timeout=180)


def configured(dll):
    api = dll.TestLabRecover
    api.argtypes = [PTR, U32, PTR, U32, U32, PTR, PTR]
    api.restype = I32
    return api


def native(api, original, row, cut=0):
    image = bytearray(original)
    capture = bytearray(len(image)) if cut else None
    view = C.c_ubyte * len(image)
    vector = (U64 * len(row['journal']))(*row['journal'])
    stats = (U32 * 9)()
    status = api(view.from_buffer(image), len(image), vector, len(vector), cut,
                 view.from_buffer(capture) if capture is not None else None, stats)
    return status, image, capture, list(stats)


def primary_payload(image, row):
    """Independent parser, confined to this bounded stock-debugfs v3 log."""
    journal = row['journal']
    start = struct.unpack_from('>I', image, journal[0] * BS + 28)[0]
    descriptor = journal[start] * BS
    magic, kind, sequence = struct.unpack_from('>III', image, descriptor)
    if (magic, kind) != (0xc03b3998, 1):
        raise ValueError('Expected first stock-debugfs descriptor')
    at, payload = 12, start + 1
    while at + 16 <= BS - 4:
        low, flags, high, _ = struct.unpack_from('>IIII', image, descriptor + at)
        if not low and not high:
            return descriptor, at, journal[payload] * BS, sequence
        at += 16 + (0 if flags & 2 else 16)
        if not flags & 4:
            payload += 1
        if flags & 8:
            break
    raise ValueError('Fixture lacks a primary-superblock journal tag')


def payload_variant(original, row, change, *, repair=True):
    image = bytearray(original)
    descriptor, at, payload, sequence = primary_payload(image, row)
    change(image, payload)
    if repair:
        candidate = image[payload + SB:payload + SB + 1024]
        struct.pack_into('<I', image, payload + SB + 1020, crc32c(candidate[:1020]))
        identity = image[SB + 104:SB + 120]
        struct.pack_into('>I', image, descriptor + at + 12,
                         crc32c(identity + struct.pack('>I', sequence) + image[payload:payload + BS]))
        block = bytearray(image[descriptor:descriptor + BS]); block[-4:] = bytes(4)
        struct.pack_into('>I', image, descriptor + BS - 4, crc32c(identity + block))
    return image


def recover(directory, api, report):
    rows = json.loads((directory / 'inputs.json').read_text())
    oracle = []
    for name in ('debugfs', 'kernel-matched'):
        row = rows[name]
        original = (directory / f'{name}-crash.raw').read_bytes()
        status, final, _, stats = native(api, original, row)
        if status or not stats[4] or not stats[5] or not stats[6]:
            raise ValueError(f'{name}: native recovery status {status:#x}, stats {stats}')
        before, after = original[SB:SB + 1024], final[SB:SB + 1024]
        if before[512:] != after[512:] or before[136:196].split(b'\0')[0] != after[136:196].split(b'\0')[0]:
            raise ValueError('Recovery changed checksum sector or visible mount path')
        if crc32c(after[:1020]) != struct.unpack_from('<I', after, 1020)[0]:
            raise ValueError('Final primary CRC is invalid')
        if struct.unpack_from('<I', after, 96)[0] & 4:
            raise ValueError('Successful recovery left needs-recovery set')
        if any(final[b * BS:(b + 1) * BS] != original[b * BS:(b + 1) * BS] for b in row['journal'][1:]):
            raise ValueError('Windows modified original Linux journal records')
        filename = f'{name}-windows-clean.raw'
        (directory / filename).write_bytes(final)
        oracle.append(dict(name=f'{name}-clean', image=filename, clean=True))
        report['positive'].append(dict(name=name, status='0x00000000', stats=stats,
                                      final_sha256=hashlib.sha256(final).hexdigest(),
                                      second_half_fixed=True, original_journal_records_fixed=True,
                                      visible_path_fixed=True))
        # Prefixes include a first primary sector, partial ordinary metadata,
        # mid-replay, journal retired while primary dirty, and clean sector.
        for cut in sorted({1, 2, stats[0] // 2, stats[0] - 3, stats[0] - 1}):
            failed, changed, capture, observed = native(api, original, row, cut)
            if failed >= 0 or observed[0] != cut or capture != changed:
                raise ValueError(f'Fault did not stop at complete event {cut}')
            retry, retried, _, retry_stats = native(api, capture, row)
            clean = not struct.unpack_from('<I', capture, SB + 96)[0] & 4
            if not clean and (retry or retried != final):
                raise ValueError(f'{name}: repeated Windows recovery failed to converge at cut {cut}: {retry:#x}')
            filename = f'{name}-cut-{cut}.raw'
            (directory / filename).write_bytes(capture)
            oracle.append(dict(name=f'{name}-cut-{cut}', image=filename, clean=clean))
            report['cuts'].append(dict(input=name, event=cut, failure=f'0x{failed & 0xffffffff:08x}',
                                       stats=observed, retry_converged=not clean,
                                       primary_clean=clean, sha256=hashlib.sha256(capture).hexdigest()))
    # Genuine first-mount path-change input is valid Linux but unsupported by
    # the strict experimental transition whitelist. Prove refusal before I/O,
    # then independently let Linux recover a copy of that original input.
    original = (directory / 'kernel-crash.raw').read_bytes()
    status, unchanged, _, stats = native(api, original, rows['kernel'])
    if status != I32(0xc00000bb).value or unchanged != original or stats[0] or stats[1] or stats[2]:
        raise ValueError('First-mount visible-path change was not refused without writes')
    report['rejects'].append(dict(name='genuine-kernel-first-mount-path-change', status='0xc00000bb',
                                  writes=stats[1], flushes=stats[2], image_unchanged=True))
    shutil.copyfile(directory / 'kernel-crash.raw', directory / 'kernel-refused-linux.raw')
    oracle.append(dict(name='linux-recovers-windows-refused-first-mount-input',
                       image='kernel-refused-linux.raw', clean=False))

    original = (directory / 'debugfs-crash.raw').read_bytes()
    row = rows['debugfs']
    variants = {
        'natural-valid-unsupported-second-half': payload_variant(original, row,
            lambda image, base: image.__setitem__(base + SB + 640, image[base + SB + 640] ^ 1)),
        'natural-valid-unsupported-prefix': payload_variant(original, row,
            lambda image, base: image.__setitem__(base, image[base] ^ 1)),
        'natural-valid-unsupported-visible-path': payload_variant(original, row,
            lambda image, base: image.__setitem__(base + SB + 137, image[base + SB + 137] ^ 1)),
        'bad-original-payload-checksum': payload_variant(original, row,
            lambda image, base: image.__setitem__(base + SB + 12, image[base + SB + 12] ^ 1), repair=False),
    }
    descriptor, _, _, _ = primary_payload(original, row)
    bad = bytearray(original); bad[descriptor + BS - 1] ^= 1
    variants['bad-original-descriptor-checksum'] = bad
    bad = bytearray(original); bad[SB + 1020] ^= 1
    variants['bad-primary-crc'] = bad
    bad = bytearray(original); bad[SB + 104] ^= 1
    struct.pack_into('<I', bad, SB + 1020, crc32c(bad[SB:SB + 1020]))
    variants['unbound-primary-uuid'] = bad
    for name, image in variants.items():
        status, result, _, stats = native(api, image, row)
        if status >= 0 or result != image or stats[0] or stats[1] or stats[2]:
            raise ValueError(f'{name}: unsupported or corrupt input changed disk')
        report['rejects'].append(dict(name=name, status=f'0x{status & 0xffffffff:08x}',
                                      writes=stats[1], flushes=stats[2], image_unchanged=True))
    (directory / 'linux-cases.json').write_text(json.dumps(oracle, indent=2))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory', type=Path)
    parser.add_argument('--uuid', required=True)
    parser.add_argument('--inputs-ready', action='store_true')
    args = parser.parse_args()
    directory = args.directory.resolve()
    if ROOT / 'build' not in directory.parents or directory.is_symlink():
        parser.error('Choose an isolated run directory below checkout/build')
    if not args.inputs_ready:
        directory.mkdir(parents=True, exist_ok=False)
    report = dict(result='incomplete', scope=__doc__, positive=[], rejects=[], cuts=[])
    try:
        if not args.inputs_ready:
            linux('prepare', directory, uuid.UUID(args.uuid))
        report['input_provenance'] = json.loads((directory / 'inputs.json').read_text())
        report['harness_sha256'] = {
            name: hashlib.sha256((ROOT / 'tests' / name).read_bytes()).hexdigest() for name in
            ('check_lab_recovery.py', 'lab_recovery_linux.py', 'build_lab_recovery_host.py', 'lab_recovery_host.c')}
        dll = C.WinDLL(str(compiled(directory / 'compiled', args.uuid)))
        recover(directory, configured(dll), report)
        linux('verify', directory, args.uuid)
        report['linux_oracle'] = json.loads((directory / 'linux-result.json').read_text())
        report['result'] = 'pass'
    except BaseException as error:
        report.update(result='fail', error=repr(error))
        raise
    finally:
        removed = []
        for path in directory.iterdir():
            # Every image below this fresh, private run root is generated by
            # this harness. No recursion, input disk or external user path.
            if path.suffix in ('.raw', '.blocks', '.bytes', '.commands'):
                if path.is_symlink() or not path.is_file():
                    raise ValueError('Refusing to delete a redirected run artifact')
                path.unlink(); removed.append(path.name)
        report['removed_images_and_payloads'] = removed
        report['remaining_images'] = [x.name for x in directory.glob('*.raw')]
        (directory / 'report.json').write_text(json.dumps(report, indent=2))


if __name__ == '__main__':
    main()
