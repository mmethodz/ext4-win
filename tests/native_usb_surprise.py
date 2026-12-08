"""Keep a native file handle open across physical USB removal and replacement."""
import argparse
import ctypes as C
import json
import os
from pathlib import Path
import subprocess
import time

ACK = b'owner\nsurprise removal acknowledged\n'
REPLACEMENT_WRITE = b'new replacement acknowledged\n'


def run(options, ctl):
    if os.environ.get('COMPUTERNAME') != 'EXT4LAB':
        raise ValueError('Only the disposable Windows guest may run this workload')
    root = Path('R:/')
    if (root / 'ext4-win-fixture').read_bytes() != b'ext4-win-test-v1\n' or (root / 'private/owner.txt').read_bytes() != b'owner\n':
        raise ValueError('Original fixture identity/content mismatch')
    kernel = C.WinDLL('kernel32', use_last_error=True)
    ptr, u32 = C.c_void_p, C.c_uint32

    def api(name, result, *args):
        fn = getattr(kernel, name)
        fn.restype, fn.argtypes = result, args
        return fn

    create = api('CreateFileW', ptr, C.c_wchar_p, u32, u32, ptr, u32, u32, ptr)
    seek = api('SetFilePointerEx', C.c_int, ptr, C.c_int64, ptr, u32)
    write = api('WriteFile', C.c_int, ptr, ptr, u32, ptr, ptr)
    flush = api('FlushFileBuffers', C.c_int, ptr)
    read = api('ReadFile', C.c_int, ptr, ptr, u32, ptr, ptr)
    close = api('CloseHandle', C.c_int, ptr)
    query = api('QueryDosDeviceW', u32, C.c_wchar_p, C.c_wchar_p, u32)
    steps = []

    def letter(name):
        text = C.create_unicode_buffer(32768)
        return text.value if query(name, text, len(text)) else None

    def write_old(name, data):
        used, buffer = u32(), C.create_string_buffer(data)
        C.set_last_error(0)
        ok = bool(write(handle, buffer, len(data), C.byref(used), None))
        row = dict(operation=name, success=ok, error=C.get_last_error(), bytes=used.value)
        steps.append(row)
        print('USB_SURPRISE_STEP ' + json.dumps(row), flush=True)
        return row

    def flush_old(name):
        C.set_last_error(0)
        ok = bool(flush(handle))
        row = dict(operation=name, success=ok, error=C.get_last_error())
        steps.append(row)
        print('USB_SURPRISE_STEP ' + json.dumps(row), flush=True)
        return row

    def read_old():
        used, buffer = u32(), C.create_string_buffer(128)
        seek(handle, 0, None, 0)
        C.set_last_error(0)
        ok = bool(read(handle, buffer, len(buffer), C.byref(used), None))
        return dict(success=ok, error=C.get_last_error(), bytes=used.value, data_hex=buffer.raw[:used.value].hex())

    def control(*args):
        return subprocess.run([str(ctl), *args], capture_output=True, text=True, errors='replace', timeout=60)

    handle = create(str(root / 'private/owner.txt'), 0xc0000000, 7, None, 3, 0x80, None)
    if handle == ptr(-1).value:
        raise C.WinError(C.get_last_error())
    original_link = letter('R:')
    try:
        if not seek(handle, 6, None, 0):
            raise C.WinError(C.get_last_error())
        row = write_old('acknowledged_write', ACK[6:])
        if not row['success'] or row['bytes'] != len(ACK) - 6 or not flush_old('acknowledged_flush')['success']:
            raise ValueError('The pre-removal write was not acknowledged durably')
        print('EXT4LAB USB_SURPRISE_READY', flush=True)
        deadline = time.monotonic() + 120
        while time.monotonic() < deadline:
            result = read_old()
            if letter('R:') is None or not result['success']:
                break
            time.sleep(.25)
        else:
            raise ValueError('Windows did not observe surprise removal')
        removed_read = read_old()
        removed_link = letter('R:')
        print('EXT4LAB USB_SURPRISE_DETACHED', flush=True)
        deadline = time.monotonic() + 120
        mount = None
        while time.monotonic() < deadline:
            mount = control('mount', '--partition-id', '{' + options['ReplacementPartition'] + '}', '--letter', 'S', '--read-write')
            if mount.returncode == 0:
                break
            time.sleep(2)
        if mount is None or mount.returncode or options['ReplacementUuid'].lower() not in mount.stdout.lower():
            raise ValueError('Different replacement volume did not mount with its own identity: ' + (mount.stdout + mount.stderr if mount else 'no result'))
        replacement = Path('S:/')
        marker = ('replacement ' + options['ReplacementUuid'] + '\n').encode()
        if (replacement / 'usb-media-id').read_bytes() != marker or (replacement / 'private/owner.txt').read_bytes() != b'replacement-owner\n':
            raise ValueError('Replacement exposed old media contents')
        for operation, data in (('stale_write_on_replacement', b'FORBIDDEN STALE HANDLE\n'),):
            seek(handle, 0, None, 0)
            row = write_old(operation, data)
            if row['success'] or row['bytes'] or not row['error']:
                raise ValueError('Old handle accepted a write after media replacement')
        if flush_old('stale_flush_on_replacement')['success']:
            raise ValueError('Old handle falsely acknowledged replacement durability')
        if letter('R:') is not None:
            raise ValueError('Old temporary drive letter survived surprise removal')
        with (replacement / 'replacement-written.bin').open('xb') as file:
            file.write(REPLACEMENT_WRITE)
            file.flush()
            os.fsync(file.fileno())
        seek(handle, 0, None, 0)
        again = write_old('stale_write_after_new_fsync', b'STILL FORBIDDEN\n')
        if again['success'] or again['bytes'] or not again['error']:
            raise ValueError('Old handle became writable after new volume fsync')
        if not close(handle):
            raise C.WinError(C.get_last_error())
        handle = None
        if (replacement / 'private/owner.txt').read_bytes() != b'replacement-owner\n' or (replacement / 'usb-media-id').read_bytes() != marker:
            raise ValueError('Old-handle cleanup changed replacement contents')
        rows = control('volumes', 'list')
        if rows.returncode or options['ReplacementUuid'].lower() not in rows.stdout.lower():
            raise ValueError('New filesystem identity is missing from native volume discovery')
        unmount = control('unmount', 'S:')
        if unmount.returncode:
            raise ValueError('Replacement did not dismount cleanly: ' + unmount.stdout + unmount.stderr)
        if letter('R:') is not None or letter('S:') is not None:
            raise ValueError('A removed temporary drive letter remains')
        report = dict(steps=steps, original_link=original_link, removed_link=removed_link,
                      removed_read=removed_read, replacement_mount=mount.stdout, volume_rows=rows.stdout,
                      old_partition=options['OriginalPartition'], old_uuid=options['OriginalUuid'],
                      replacement_partition=options['ReplacementPartition'], replacement_uuid=options['ReplacementUuid'],
                      replacement_clean_dismount=True, passed=True)
        print('USB_SURPRISE_REPORT ' + json.dumps(report), flush=True)
    finally:
        if handle is not None:
            close(handle)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('options', type=Path)
    parser.add_argument('--ctl', type=Path, required=True)
    args = parser.parse_args()
    run(json.loads(args.options.read_text()), args.ctl)
