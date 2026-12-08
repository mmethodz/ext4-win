"""Compile cache-stat control code and check fixed bounds without device access."""
import ctypes as C
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'tools'))
import build
import native_cache_stats as client


def main():
    output = ROOT / 'build/cache-stats-check'
    output.mkdir(parents=True, exist_ok=True)
    lock = output / 'runner.lock'
    with lock.open('x') as stream: stream.write(str(os.getpid()))
    try:
        vc, sdk = build.msvc(), build.windows_sdk()
        wdk = build.windows_wdk(sdk)
        compiler = vc / 'bin/Hostx64/x64'
        km = wdk / 'Include' / build.KIT / 'km'
        includes = [build.SOURCE / 'include', build.SOURCE / 'include/linux', km, km / 'crt',
                    sdk / 'Include' / build.KIT / 'shared', vc / 'include']
        flags = ['/nologo', '/c', '/O2', '/Oi', '/Gy', '/Zl', '/GS-', '/D_AMD64_', '/DAMD64',
                 '/D_WIN64', '/D_WIN32_WINNT=0x0A00', '/DNTDDI_VERSION=0x0A000008', '/D__KERNEL__',
                 '/DUNICODE', '/D_UNICODE', '/DNDEBUG', '/DWINNT=1', '/wd4996']
        # Compile the actual dispatchers too, without touching shared objects.
        subprocess.run([compiler / 'cl.exe', *flags, '/kernel', *[f'/I{x}' for x in includes],
                        build.SOURCE / 'devctl.c', build.SOURCE / 'fsctl.c'], cwd=output, check=True)
        source = (build.SOURCE / 'devctl.c').read_text()
        start = source.index('static NTSTATUS Ext4VolumeCacheStats(')
        end = source.index('\nNTSTATUS\nExt2DeviceControl ', start)
        function = source[start:end]
        assert not any(name in function for name in ('AllocatePool', 'malloc(', 'ZwCreate', 'IoBuild'))
        host = output / 'cache_stats_host.c'
        host.write_text('''#include "ext2fs.h"
#include "ext4inode_cache.h"
static ULONG Calls, Mode, Locks;
static BOOLEAN HostAcquire(PERESOURCE resource, BOOLEAN wait) { ++Locks; return TRUE; }
static VOID HostRelease(PERESOURCE resource) { --Locks; }
static VOID HostQuery(PEXT2_VCB vcb, EXT4_INODE_CACHE_STATS *stats) {
    ++Calls; RtlZeroMemory(stats, sizeof(*stats));
    if (!Mode) return;
    stats->Hits = 0x100000001ull; stats->Misses = 2; stats->Stores = 3;
    stats->RejectedStores = 4; stats->Invalidations = 5; stats->Epoch = 0x200000006ull;
    stats->Slots = 4096; stats->Bytes = 1048576; stats->Writers = 7;
}
#undef ExAcquireResourceSharedLite
#undef ExReleaseResourceLite
#define ExAcquireResourceSharedLite HostAcquire
#define ExReleaseResourceLite HostRelease
#define Ext4QueryInodeCacheStats HostQuery
''' + function + '''
__declspec(dllexport) NTSTATUS TestCacheStats(PVOID buffer, ULONG input, ULONG output,
                                            ULONG mode, ULONG mounted, PULONG_PTR returned) {
    EXT2_VCB vcb; RtlZeroMemory(&vcb, sizeof(vcb));
    Calls = 0; Locks = 0; Mode = mode; vcb.Flags = mounted ? VCB_MOUNTED : 0;
    return Ext4VolumeCacheStats(&vcb, buffer, input, output, returned);
}
__declspec(dllexport) ULONG TestCacheCalls(VOID) { return Calls; }
__declspec(dllexport) ULONG TestCacheLocks(VOID) { return Locks; }
__declspec(dllexport) ULONG TestCacheIoctl(VOID) { return EXT4CTL_CACHE_STATS; }
''')
        subprocess.run([compiler / 'cl.exe', *flags, *[f'/I{x}' for x in includes], host], cwd=output, check=True)
        dll = output / 'cache-stats.dll'
        lib = sdk / 'Lib' / build.KIT / 'um/x64'
        subprocess.run([compiler / 'link.exe', '/nologo', '/dll', '/noentry', '/nodefaultlib', '/opt:ref',
                        f'/out:{dll}', output / 'cache_stats_host.obj', lib / 'ntdll.lib',
                        vc / 'lib/x64/vcruntime.lib', vc / 'lib/x64/libcmt.lib',
                        sdk / 'Lib' / build.KIT / 'ucrt/x64/ucrt.lib'], cwd=output, check=True)
        native = C.WinDLL(str(dll))
        native.TestCacheStats.argtypes = [C.c_void_p, *([C.c_uint32] * 4), C.POINTER(C.c_size_t)]
        native.TestCacheStats.restype = C.c_uint32
        for name in ('TestCacheCalls', 'TestCacheLocks', 'TestCacheIoctl'):
            getattr(native, name).argtypes = []
            getattr(native, name).restype = C.c_uint32
        assert native.TestCacheIoctl() == client.CACHE_STATS_IOCTL
        for size in (0, 1, 71, 73, 1024):
            buffer = C.create_string_buffer(b'\xa7' * 1100)
            before, returned = buffer.raw, C.c_size_t(999)
            assert native.TestCacheStats(buffer, 0, size, 1, 1, C.byref(returned)) == 0xc000000d
            assert returned.value == 0 and buffer.raw == before
            assert native.TestCacheCalls() == 0 and native.TestCacheLocks() == 0
        for mode in (0, 1):
            buffer = C.create_string_buffer(b'\xa7' * 100)
            returned = C.c_size_t(999)
            assert native.TestCacheStats(buffer, 0, 72, mode, 1, C.byref(returned)) == 0
            assert returned.value == 72 and buffer.raw[72:100] == b'\xa7' * 28
            values = client.decode(buffer.raw[:72])
            if not mode:
                assert all(not value for name, value in values.items() if name not in ('version', 'size'))
            else:
                assert values == dict(zip(client.FIELDS, (1, 72, 0x100000001, 2, 3, 4, 5,
                                                          0x200000006, 4096, 1048576, 7, 0)))
            assert native.TestCacheCalls() == 1 and native.TestCacheLocks() == 0
        returned = C.c_size_t(999)
        buffer = C.create_string_buffer(100)
        assert native.TestCacheStats(buffer, 1, 72, 1, 1, C.byref(returned)) == 0xc000000d
        assert native.TestCacheCalls() == 0 and returned.value == 0
        assert native.TestCacheStats(None, 0, 72, 1, 1, C.byref(returned)) == 0xc000000d
        assert native.TestCacheStats(buffer, 0, 72, 1, 0, C.byref(returned)) == 0xc000026e
        assert native.TestCacheCalls() == 0 and native.TestCacheLocks() == 0
        for bad in (b'', bytes(72), client.REPLY.pack(2, 72, *([0] * 10))):
            try: client.decode(bad)
            except ValueError: pass
            else: raise AssertionError('Malformed response accepted')
        result = dict(ioctl=hex(client.CACHE_STATS_IOCTL), reply_bytes=72,
                      wrong_output_sizes_refused=[0, 1, 71, 73, 1024], wrong_input_and_null_refused=True,
                      zero_cache_snapshot_preserved=True, integer_counters_without_truncation=True,
                      unmounted_volume_refused=True, invalid_requests_query_no_cache=True,
                      kernel_dispatchers_compiled=['devctl.c', 'fsctl.c'],
                      actual_control_function_sha256=hashlib.sha256(function.encode()).hexdigest(),
                      device_operations=False, cache_backend='deterministic snapshot mock',
                      invocation='python tests/native_cache_stats.py E:')
        (output / 'report.json').write_text(json.dumps(result, indent=2) + '\n')
        print(json.dumps(result))
    finally:
        lock.unlink()


if __name__ == '__main__': main()
