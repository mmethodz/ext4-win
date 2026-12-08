"""Linux-created htree fixtures, production native lookup checks, and fsck oracle."""
import argparse
import ctypes
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import struct
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / 'build/indexed-check'
NAMES = [f'file{i:04d}.txt' for i in range(700)]
HOST_BYTES = b'host indexed leaf checksum test\n'
NATIVE_BYTES = b'native indexed unlink transaction\n'

def run(*args, accepted=(0,)):
    result = subprocess.run([str(x) for x in args], capture_output=True, text=True)
    if result.returncode not in accepted:
        raise RuntimeError(f'{args}: {result.stdout}\n{result.stderr}')
    return result.stdout

def inode(image, name):
    return int(re.search(r'Inode:\s+(\d+)', run('debugfs', '-R', f'stat {name}', image))[1])

def build():
    from make_fixture import build as fixture
    OUT.mkdir(parents=True, exist_ok=True)
    profiles = [('4k', 4096, False, True), ('1k-seed', 1024, True, True), ('4k-nocsum', 4096, False, False)]
    for label, block, seed, csum in profiles:
        image = OUT / f'indexed-{label}.raw'
        fixture(image, block_size=block, checksum_seed=seed, partition_only=True, metadata_checksums=csum)
        with tempfile.TemporaryDirectory() as temporary:
            mount = Path(temporary)
            run('mount', '-t', 'ext4', '-o', 'loop,rw,nodev,nosuid,noexec', image, mount)
            try:
                directory = mount / 'indexed'
                directory.mkdir(mode=0o755)
                for name in NAMES:
                    (directory / name).touch()
                (directory / 'host-victim.txt').write_bytes(HOST_BYTES)
                (mount / 'kept-host-link.txt').hardlink_to(directory / 'host-victim.txt')
                (directory / 'native-victim.txt').write_bytes(NATIVE_BYTES)
                os.sync()
            finally:
                run('umount', mount)
        run('e2fsck', '-fyD', image, accepted=(0, 1))
        run('e2fsck', '-fn', image)
        directory = inode(image, '/indexed')
        root = int(run('debugfs', '-R', 'bmap /indexed 0', image).strip())
        data = image.read_bytes()
        levels = data[root * block + 30]
        if levels: raise ValueError('Expected a depth-zero Linux htree fixture')
        manifest = dict(profile=label, bytes=block, dir=directory, root=root,
            host=inode(image, '/indexed/host-victim.txt'), native=inode(image, '/indexed/native-victim.txt'),
            sha256=hashlib.sha256(data).hexdigest(), source='Linux ext4 kernel and e2fsck -D',
            hash_version=data[root * block + 28], depth=levels)
        (OUT / f'indexed-{label}.json').write_text(json.dumps(manifest, indent=2))
        print(f'Created Linux indexed fixture {label}: {manifest}', flush=True)
    # Keep the known disposable GPT/VHD wrapper and replace only its partition.
    wrapper = bytearray((ROOT / 'build/tests/ext4-native.vhd').read_bytes())
    wrapper[1024**2:65*1024**2] = (OUT/'indexed-4k.raw').read_bytes()
    (OUT/'indexed-native.vhd').write_bytes(wrapper)

def host():
    from build_indexed_host import build_host
    dll = ctypes.CDLL(str(build_host()))
    dll.TestIndexed.restype = ctypes.c_uint32
    dll.TestIndexed.argtypes = [ctypes.c_void_p, ctypes.c_uint64, ctypes.c_uint32, ctypes.c_uint32,
        ctypes.c_char_p, ctypes.c_uint32, ctypes.c_ubyte, ctypes.POINTER(ctypes.c_uint64), ctypes.POINTER(ctypes.c_uint32)]
    results = []
    for manifest_path in sorted(OUT.glob('indexed-*.json')):
        if not re.fullmatch(r'indexed-(4k|1k-seed|4k-nocsum)\.json', manifest_path.name): continue
        manifest = json.loads(manifest_path.read_text())
        label = manifest['profile']
        original = (OUT/f'indexed-{label}.raw').read_bytes()
        image = bytearray(original)
        block, root = manifest['bytes'], manifest['root']
        def call(blob, name=b'host-victim.txt', number=None, apply=False):
            buffer = (ctypes.c_ubyte * len(blob)).from_buffer(blob)
            home, position = ctypes.c_uint64(), ctypes.c_uint32()
            status = dll.TestIndexed(buffer, len(blob), manifest['dir'], number or manifest['host'],
                name, len(name), apply, ctypes.byref(home), ctypes.byref(position))
            return status, home.value, position.value
        status, home, position = call(image)
        if status: raise ValueError(f'{label} valid lookup failed {status:08x}')
        if image != original: raise ValueError('Lookup mutated the image')
        status, _, _ = call(image, b'missing-entry.txt')
        if status != 0xc0000034: raise ValueError(f'Missing entry returned {status:08x}')
        for case, offset, value, expected in (
            ('depth-one', root*block+30, 1, 0xc00000bb),
            ('unsupported-hash', root*block+28, 6, 0xc00000bb),
            ('root-count-zero', root*block+34, 0, 0xc0000032),
            ('leaf-bad-rec-len', home*block+4, 1, 0xc0000032)):
            damaged = bytearray(original)
            damaged[offset] = value
            before = bytes(damaged)
            result, _, _ = call(damaged)
            if result != expected or damaged != before:
                raise ValueError(f'{label}/{case} unsafe refusal {result:08x}')
        status, _, _ = call(image, number=manifest['native'])
        if status != 0xc0000032 or image != original:
            raise ValueError('Expected-inode mismatch was accepted or changed bytes')
        status, _, _ = call(image, apply=True)
        if status: raise ValueError(f'{label} unlink failed {status:08x}')
        if image[root*block:(root+1)*block] != original[root*block:(root+1)*block]:
            raise ValueError('Indexed root changed')
        (OUT/f'indexed-{label}-after.raw').write_bytes(image)
        results.append(dict(profile=label, leaf=home, offset=position, lookup='passed',
            refusal_cases=5, index_unchanged=True, leaf_checksum='production code',
            inode_encoder='production code', mutation='one of two hardlinks removed'))
    (OUT/'host-results.json').write_text(json.dumps(results, indent=2))
    print(json.dumps(results, indent=2))

def verify(native=None, keep_images=False):
    sys.path.insert(0, str(ROOT/'tests/guest'))
    from image_lifecycle import consume_image_handoff
    paths = [native] if native else sorted(OUT.glob('indexed-*-after.raw'))
    for source in paths:
        with consume_image_handoff(source, 'qemu_indexed_unlink', keep_images=keep_images) as data:
            _verify_source(source, data, bool(native))


def _verify_source(source, data, native):
    with tempfile.TemporaryDirectory() as temporary:
        work = Path(temporary)
        image = work/'verify.raw'
        if source.suffix == '.vhd': data = data[1024**2:65*1024**2]
        image.write_bytes(data)
        fsck_before = run('e2fsck', '-fn', image)
        flags = int(re.search(r'Flags:\s+(0x[0-9a-fA-F]+)',
            run('debugfs', '-R', 'stat /indexed', image))[1], 16)
        if flags != 0x81000: raise ValueError('Indexed directory inode flags were changed')
        mount = work/'mnt'; mount.mkdir()
        run('mount', '-t', 'ext4', '-o', 'loop,rw,nodev,nosuid,noexec', image, mount)
        try:
            directory = mount/'indexed'
            expected = sorted(NAMES + (['host-victim.txt'] if native else ['native-victim.txt']))
            if sorted(p.name for p in directory.iterdir()) != expected:
                raise ValueError('Unexpected indexed namespace after unlink')
            if (mount/'kept-host-link.txt').read_bytes() != HOST_BYTES:
                raise ValueError('Kept hardlink data changed')
            if native and (directory/'host-victim.txt').stat().st_nlink != 2:
                raise ValueError('Unrelated host target link count changed')
            if not native and (mount/'kept-host-link.txt').stat().st_nlink != 1:
                raise ValueError('Removed host link still counted')
            (directory/'linux-after-unlink.txt').write_bytes(b'Linux indexed insertion works\n')
            os.sync()
        finally:
            run('umount', mount)
        run('e2fsck', '-fn', image)
        report = dict(image=str(source), e2fsck_before='passed', linux_lookup_enumeration='passed',
            surviving_entries=701, index_flag_preserved=True, linux_indexed_insert='passed', e2fsck_after='passed')
        source.with_suffix(source.suffix+'.oracle.json').write_text(json.dumps(report, indent=2))
        native_result = source.parent/'native-indexed-result.json'
        if native_result.exists():
            result = json.loads(native_result.read_text())
            result.update(linux_oracle='passed', linux_report=source.name+'.oracle.json')
            native_result.write_text(json.dumps(result, indent=2))
        print(report, flush=True)

def guest(root):
    directory = root/'indexed'
    if (directory/'native-victim.txt').read_bytes() != NATIVE_BYTES:
        raise ValueError('Unexpected native indexed fixture')
    (directory/'native-victim.txt').unlink()
    if (directory/'native-victim.txt').exists(): raise ValueError('Deleted indexed name remains')
    if sorted(p.name for p in directory.iterdir()) != sorted(NAMES + ['host-victim.txt']):
        raise ValueError('Native deletion changed other indexed entries')
    if (directory/'host-victim.txt').read_bytes() != HOST_BYTES:
        raise ValueError('Native deletion changed neighboring bytes')
    print('INDEXED_NATIVE_UNLINK_ACK', flush=True)

def prepare_refusal():
    manifest = json.loads((OUT/'indexed-4k-nocsum.json').read_text())
    wrapper = bytearray((ROOT/'build/tests/ext4-native.vhd').read_bytes())
    image = bytearray((OUT/'indexed-4k-nocsum.raw').read_bytes())
    # A real indexed directory with an unsupported hash code exercises the
    # inherited ERR_BAD_DX_DIR read branch. No checksum is bypassed or repaired.
    image[manifest['root']*manifest['bytes']+28] = 6
    wrapper[1024**2:65*1024**2] = image
    (OUT/'indexed-refusal.vhd').write_bytes(wrapper)

def guest_refuse(root):
    directory = root/'indexed'
    if (directory/'native-victim.txt').read_bytes() != NATIVE_BYTES:
        raise ValueError('Unexpected refusal fixture data')
    try:
        list(directory.iterdir())
    except OSError as error:
        if error.winerror not in (1392, 1393): raise
        print(f'INDEXED_ENUM_REFUSED {error.winerror}', flush=True)
    else: raise ValueError('Unsupported indexed enumeration silently fell back to linear layout')
    # Call Win32 directly: the CRT maps STATUS_NOT_SUPPORTED to EINVAL and
    # discards the original Windows error number on Python's ordinary open.
    kernel = ctypes.WinDLL('kernel32', use_last_error=True)
    kernel.CreateFileW.argtypes = [ctypes.c_wchar_p, ctypes.c_uint32, ctypes.c_uint32,
        ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p]
    kernel.CreateFileW.restype = ctypes.c_void_p
    kernel.CloseHandle.argtypes = [ctypes.c_void_p]
    handle = kernel.CreateFileW(str(directory/'must-not-create.txt'), 0x40000000, 7, None, 1, 0x80, None)
    if handle != ctypes.c_void_p(-1).value:
        kernel.CloseHandle(handle)
        raise ValueError('An unsupported indexed directory accepted a new entry')
    error = ctypes.get_last_error()
    if error not in (5, 50, 1392, 1393): raise ctypes.WinError(error)
    print(f'INDEXED_CREATE_REFUSED {error}', flush=True)
    if (directory/'native-victim.txt').read_bytes() != NATIVE_BYTES:
        raise ValueError('Refusal changed existing file bytes')
    print('INDEXED_NATIVE_REFUSAL_ACK', flush=True)

if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('step', choices=('build', 'host', 'verify', 'guest', 'prepare-refusal', 'guest-refuse'))
    parser.add_argument('path', type=Path, nargs='?')
    parser.add_argument('--keep-images', action='store_true', help='Retain a consumed run-owned native capture for diagnosis')
    args = parser.parse_args()
    if args.step == 'build': build()
    elif args.step == 'host': host()
    elif args.step == 'verify': verify(args.path, args.keep_images)
    elif args.step == 'prepare-refusal': prepare_refusal()
    elif args.step == 'guest-refuse': guest_refuse(args.path)
    else: guest(args.path)
