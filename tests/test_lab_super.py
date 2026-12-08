"""Compile isolated production/lab native encoders and compare with GF(2) oracle."""
import ctypes as C
from pathlib import Path
import random
import struct
import subprocess
import sys
import uuid

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import build
from journal_replay import crc32c
from super_crc_neutral import neutral

UUID = uuid.UUID('7b33b794-45a2-42d0-9c35-a1b0e99bffe4')


def compile_encoder(lab):
    vc, sdk = build.msvc(), build.windows_sdk()
    wdk = build.windows_wdk(sdk)
    output = ROOT / 'build/metadata-check' / ('lab-super' if lab else 'production-super')
    output.mkdir(parents=True, exist_ok=True)
    km = wdk / 'Include' / build.KIT / 'km'
    includes = [build.SOURCE / 'include', build.SOURCE / 'include/linux', km, km / 'crt',
                sdk / 'Include' / build.KIT / 'shared', vc / 'include']
    flags = ['/nologo', '/c', '/O2', '/Gy', '/Zl', '/GS-', '/W3', '/wd4996', '/wd4995',
             '/D_AMD64_', '/DAMD64', '/D_WIN64', '/D_WIN32_WINNT=0x0A00',
             '/DNTDDI_VERSION=0x0A000008', '/D__KERNEL__', '/DUNICODE', '/D_UNICODE', '/DNDEBUG', '/DWINNT=1']
    if lab:
        flags += ['/DEXT4_LAB_512N_SUPER=1', '/DEXT4_LAB_512N_UUID={' + ','.join(f'0x{x:02x}' for x in UUID.bytes) + '}']
    compiler = vc / 'bin/Hostx64/x64'
    sources = [build.SOURCE / 'ext4/lab_super.c', build.SOURCE / 'ext4/super_csum.c']
    subprocess.run([compiler / 'cl.exe', *flags, *[f'/I{x}' for x in includes], *sources], cwd=output, check=True)
    library = output / 'encoder.dll'
    um = sdk / 'Lib' / build.KIT / 'um/x64'
    subprocess.run([compiler / 'link.exe', '/nologo', '/dll', '/noentry', '/nodefaultlib', '/opt:ref',
                    f'/out:{library}', '/export:Ext4LabSuperMatches', '/export:Ext4LabEncodeSuperTransition',
                    output / 'lab_super.obj', output / 'super_csum.obj', um / 'ntdll.lib', um / 'kernel32.lib',
                    vc / 'lib/x64/vcruntime.lib', sdk / 'Lib' / build.KIT / 'ucrt/x64/ucrt.lib', vc / 'lib/x64/libcmt.lib'], check=True)
    # Compile integration call sites without touching shared production objects.
    subprocess.run([compiler / 'cl.exe', *flags, *[f'/I{x}' for x in includes],
                    build.SOURCE / 'atomic_io.c', build.SOURCE / 'ext3/meta_tx.c'], cwd=output, check=True)
    dll = C.WinDLL(str(library))
    dll.Ext4LabEncodeSuperTransition.argtypes = [C.c_void_p, C.c_void_p]
    dll.Ext4LabEncodeSuperTransition.restype = C.c_int32
    dll.Ext4LabSuperMatches.argtypes = [C.c_void_p]
    dll.Ext4LabSuperMatches.restype = C.c_ubyte
    return dll


def checksum(image):
    struct.pack_into('<I', image, 1020, crc32c(image[:1020]))
    return image


def main():
    production, lab = compile_encoder(False), compile_encoder(True)
    rng = random.Random(20261201)
    for case in range(500):
        before = bytearray(rng.randbytes(1024))
        struct.pack_into('<HH', before, 56, 0xef53, 1)
        struct.pack_into('<III', before, 92, 4, 0xc2, 0x443)
        before[104:120], before[120:136], before[136:200] = UUID.bytes, b'EXT4LAB512N_TEST', bytes(64)
        before[136:146] = b'/lab-test\0'
        before[373] = 1
        checksum(before)
        candidate = bytearray(before)
        struct.pack_into('<II', candidate, 12, rng.getrandbits(32), rng.getrandbits(32))
        struct.pack_into('<I', candidate, 96, 0xc6)
        checksum(candidate)
        a, b = C.create_string_buffer(bytes(before), 1024), C.create_string_buffer(bytes(candidate), 1024)
        assert not production.Ext4LabSuperMatches(a)
        assert production.Ext4LabEncodeSuperTransition(a, b) & 0xffffffff == 0xc00000bb
        assert b.raw == bytes(candidate)
        assert lab.Ext4LabSuperMatches(a)
        assert lab.Ext4LabEncodeSuperTransition(a, b) == 0
        assert b.raw == neutral(before, candidate)
        assert a.raw == bytes(before) and b.raw[512:] == bytes(before[512:])
    rejected = 0
    for offset in (24, 58, 104, 120, 512, 640, 1019):
        changed = bytearray(candidate)
        changed[offset] ^= 1
        checksum(changed)
        b = C.create_string_buffer(bytes(changed), 1024)
        assert lab.Ext4LabEncodeSuperTransition(a, b) != 0
        assert b.raw == bytes(changed)
        rejected += 1
    broken = bytearray(candidate)
    broken[136:196] = b'x' * 60
    checksum(broken)
    b = C.create_string_buffer(bytes(broken), 1024)
    assert lab.Ext4LabEncodeSuperTransition(a, b) != 0 and b.raw == bytes(broken)
    print(f'500 native/Python encoder comparisons, production refusal, {rejected + 1} immutable identity/tail/path rejections passed; integration objects compiled separately.')


if __name__ == '__main__':
    main()
