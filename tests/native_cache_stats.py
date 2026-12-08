"""Read inode-cache counters: python native_cache_stats.py E: (outside timings)."""
import argparse
import ctypes as C
import json
import re
import struct


CACHE_STATS_IOCTL = (9 << 16) | (1 << 14) | (0x9a9 << 2)  # READ_ACCESS, BUFFERED
REPLY = struct.Struct('<II6Q4I')
FIELDS = ('version', 'size', 'hits', 'misses', 'stores', 'rejected_stores',
          'invalidations', 'epoch', 'slots', 'bytes', 'writers', 'reserved')


def decode(data):
    if len(data) != REPLY.size:
        raise ValueError(f'Expected {REPLY.size} cache-stat bytes, got {len(data)}')
    values = dict(zip(FIELDS, REPLY.unpack(data)))
    if values['version'] != 1 or values['size'] != REPLY.size or values['reserved']:
        raise ValueError('Unsupported cache-stat response')
    return values


def query(volume):
    if not re.fullmatch('[A-Za-z]:', volume):
        raise ValueError('Supply one mounted drive letter, for example E:')
    kernel = C.WinDLL('kernel32', use_last_error=True)
    kernel.CreateFileW.argtypes = [C.c_wchar_p, C.c_uint32, C.c_uint32, C.c_void_p,
                                  C.c_uint32, C.c_uint32, C.c_void_p]
    kernel.CreateFileW.restype = C.c_void_p
    kernel.DeviceIoControl.argtypes = [C.c_void_p, C.c_uint32, C.c_void_p, C.c_uint32,
                                      C.c_void_p, C.c_uint32, C.POINTER(C.c_uint32), C.c_void_p]
    kernel.DeviceIoControl.restype = C.c_int
    kernel.CloseHandle.argtypes = [C.c_void_p]
    kernel.CloseHandle.restype = C.c_int
    path = '\\\\.\\' + volume.upper()
    handle = kernel.CreateFileW(path, 0x80000000, 7, None, 3, 0, None)
    if handle == C.c_void_p(-1).value:
        raise C.WinError(C.get_last_error())
    try:
        buffer = C.create_string_buffer(REPLY.size)
        returned = C.c_uint32()
        if not kernel.DeviceIoControl(handle, CACHE_STATS_IOCTL, None, 0, buffer,
                                      len(buffer), C.byref(returned), None):
            raise C.WinError(C.get_last_error())
        values = decode(buffer.raw[:returned.value])
        return dict(volume=volume.upper(), **values)
    finally:
        kernel.CloseHandle(handle)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('volume', help='Mounted native ext4 drive letter, for example E:')
    args = parser.parse_args()
    print(json.dumps(query(args.volume)))
