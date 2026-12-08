"""Read storage alignment descriptors in the disposable Windows guest."""
import argparse
import ctypes as C
import json
import struct


def query(path):
    kernel = C.WinDLL('kernel32', use_last_error=True)
    kernel.CreateFileW.argtypes = [C.c_wchar_p, C.c_uint32, C.c_uint32, C.c_void_p, C.c_uint32, C.c_uint32, C.c_void_p]
    kernel.CreateFileW.restype = C.c_void_p
    kernel.DeviceIoControl.argtypes = [C.c_void_p, C.c_uint32, C.c_void_p, C.c_uint32, C.c_void_p, C.c_uint32, C.c_void_p, C.c_void_p]
    kernel.CloseHandle.argtypes = [C.c_void_p]
    handle = kernel.CreateFileW(path, 0, 3, None, 3, 0, None)
    if handle == C.c_void_p(-1).value:
        return {'path': path, 'open_error': C.get_last_error()}
    try:
        request = C.create_string_buffer(struct.pack('<III', 6, 0, 0))
        reply, used = C.create_string_buffer(1024), C.c_uint32()
        if not kernel.DeviceIoControl(handle, 0x002d1400, request, 12, reply, len(reply), C.byref(used), None):
            return {'path': path, 'alignment_error': C.get_last_error()}
        names = ('Version', 'Size', 'BytesPerCacheLine', 'BytesOffsetForCacheAlignment',
                 'BytesPerLogicalSector', 'BytesPerPhysicalSector', 'BytesOffsetForSectorAlignment')
        return {'path': path, 'returned': used.value, 'alignment': dict(zip(names, struct.unpack_from('<7I', reply)))}
    finally:
        kernel.CloseHandle(handle)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('disk', type=int)
    parser.add_argument('partition', type=int)
    args = parser.parse_args()
    for path in (f'\\\\.\\PhysicalDrive{args.disk}', f'\\\\?\\GLOBALROOT\\Device\\Harddisk{args.disk}\\Partition{args.partition}'):
        print(json.dumps(query(path)), flush=True)
