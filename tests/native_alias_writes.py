"""Exercise coherent in-place writes through Linux-created hard-link aliases."""
import ctypes as C
import mmap
import os
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier


def run(root):
    from native_rw import PATCH, DIRECT, direct_write
    kernel = C.WinDLL('kernel32', use_last_error=True)
    pointer, u32 = C.c_void_p, C.c_uint32

    def api(name, result, *arguments):
        function = getattr(kernel, name)
        function.restype, function.argtypes = result, arguments
        return function

    class Overlapped(C.Structure):
        _fields_ = [('internal', C.c_size_t), ('high', C.c_size_t),
                    ('offset', u32), ('offset_high', u32), ('event', pointer)]

    create = api('CreateFileW', pointer, C.c_wchar_p, u32, u32, pointer, u32, u32, pointer)
    close = api('CloseHandle', C.c_int, pointer)
    seek = api('SetFilePointerEx', C.c_int, pointer, C.c_int64, pointer, u32)
    write = api('WriteFile', C.c_int, pointer, pointer, u32, pointer, pointer)
    lock = api('LockFileEx', C.c_int, pointer, u32, u32, u32, u32, pointer)
    unlock = api('UnlockFileEx', C.c_int, pointer, u32, u32, u32, pointer)

    def successful_write(name, offset, payload):
        handle = create(str(root / name), 0x40000000, 7, None, 3, 0, None)
        if handle == pointer(-1).value:
            raise C.WinError(C.get_last_error())
        try:
            if not seek(handle, offset, None, 0):
                raise C.WinError(C.get_last_error())
            data, used = C.create_string_buffer(payload), u32()
            if not write(handle, data, len(payload), C.byref(used), None):
                raise C.WinError(C.get_last_error())
            if used.value != len(payload):
                raise ValueError('Short native alias WriteFile')
        finally:
            close(handle)

    def rejected_write(expected_error, offset=713, payload=PATCH):
        handle = create(str(root / 'alias.bin'), 0x40000000, 7, None, 3, 0, None)
        if handle == pointer(-1).value:
            raise C.WinError(C.get_last_error())
        try:
            if not seek(handle, offset, None, 0):
                raise C.WinError(C.get_last_error())
            data, used = C.create_string_buffer(payload), u32()
            if write(handle, data, len(payload), C.byref(used), None):
                raise ValueError('An alias write bypassed the active mapping or byte lock')
            error = C.get_last_error()
            if error != expected_error:
                raise C.WinError(error)
        finally:
            close(handle)

    with (root / 'payload.bin').open('rb', buffering=0) as first, (root / 'alias.bin').open('rb', buffering=0) as second:
        first.read(32768)
        second.read(32768)
        with (root / 'alias.bin').open('r+b', buffering=0) as writer:
            writer.seek(713)
            if writer.write(PATCH) != len(PATCH):
                raise ValueError('Short native buffered alias write')
            os.fsync(writer.fileno())
        for reader in (first, second):
            reader.seek(713)
            if reader.read(len(PATCH)) != PATCH:
                raise ValueError('A warmed alias cache missed a buffered write')
        direct_write(root / 'alias.bin', 8192)
        for reader in (first, second):
            reader.seek(8192)
            if reader.read(4096) != DIRECT:
                raise ValueError('A warmed alias cache missed a direct write')
        with mmap.mmap(first.fileno(), 0, access=mmap.ACCESS_READ) as view, mmap.mmap(second.fileno(), 0, access=mmap.ACCESS_READ) as other:
            for mapped in (view, other):
                if mapped[8192:12288] != DIRECT or mapped[713:713 + len(PATCH)] != PATCH:
                    raise ValueError('A source or alias mapping missed previous writes')
            changed = b'changed while mapped!'
            successful_write('alias.bin', 713, changed)
            for mapped in (view, other):
                if mapped[713:713 + len(changed)] != changed:
                    raise ValueError('A read-only alias view missed a buffered write')
            for reader in (first, second):
                reader.seek(713)
                if reader.read(len(changed)) != changed:
                    raise ValueError('A buffered alias reader missed a mapped-peer write')
            successful_write('payload.bin', 713, PATCH)
            changed_direct = b'direct while mapped'.ljust(4096, b'?')
            direct_write(root / 'alias.bin', 8192, changed_direct)
            for mapped in (view, other):
                if mapped[8192:12288] != changed_direct:
                    raise ValueError('A read-only alias view missed an aligned direct write')
            direct_write(root / 'payload.bin', 8192)
            for mapped in (view, other):
                if mapped[8192:12288] != DIRECT or mapped[713:713 + len(PATCH)] != PATCH:
                    raise ValueError('Source and alias mappings missed restored final bytes')
        handle = create(str(root / 'payload.bin'), 0x80000000, 7, None, 3, 0, None)
        if handle == pointer(-1).value:
            raise C.WinError(C.get_last_error())
        try:
            region = Overlapped()
            region.offset = 713
            if not lock(handle, 3, 0, len(PATCH), 0, C.byref(region)):
                raise C.WinError(C.get_last_error())
            try:
                rejected_write(33)
            finally:
                if not unlock(handle, 0, len(PATCH), 0, C.byref(region)):
                    raise C.WinError(C.get_last_error())
        finally:
            close(handle)
    # A new write must succeed once every conflicting mapping and lock is gone.
    with (root / 'alias.bin').open('r+b', buffering=0) as writer:
        writer.seek(713)
        writer.write(PATCH)
        os.fsync(writer.fileno())
        length = writer.seek(0, 2)
        rejected_write(50, length, b'x')
        if writer.seek(0, 2) != length:
            raise ValueError('Refused alias extension changed EOF')
        try:
            view = mmap.mmap(writer.fileno(), 0, access=mmap.ACCESS_WRITE)
        except OSError as error:
            if error.winerror != 50:
                raise
        else:
            view.close()
            raise ValueError('A hard-link alias unexpectedly admitted a writable mapping')
    # Keep opening and dropping pathname handles while both aliases write.
    # Repeating the same bytes gives every interleaving an exact read oracle.
    start = Barrier(4)

    def open_close(name):
        start.wait(timeout=30)
        for _ in range(160):
            with (root / name).open('rb', buffering=0) as reader:
                reader.seek(713)
                if reader.read(len(PATCH)) != PATCH:
                    raise ValueError('Concurrent alias reopen observed stale bytes')
                reader.seek(8192)
                if reader.read(4096) != DIRECT:
                    raise ValueError('Concurrent alias reopen observed stale direct bytes')

    def overwrite(name):
        start.wait(timeout=30)
        for iteration in range(32):
            handle = create(str(root / name), 0x40000000, 7, None, 3, 0, None)
            if handle == pointer(-1).value:
                raise C.WinError(C.get_last_error())
            try:
                if not seek(handle, 713, None, 0):
                    raise C.WinError(C.get_last_error())
                data, used = C.create_string_buffer(PATCH), u32()
                if not write(handle, data, len(PATCH), C.byref(used), None):
                    error = C.get_last_error()
                    raise OSError(error, f'Concurrent WriteFile failed for {name} iteration {iteration}: {C.FormatError(error)}')
                if used.value != len(PATCH):
                    raise ValueError('Concurrent native alias write was short')
            finally:
                close(handle)

    with ThreadPoolExecutor(max_workers=4) as threads:
        pending = [threads.submit(open_close, name) for name in ('payload.bin', 'alias.bin')]
        pending += [threads.submit(overwrite, name) for name in ('payload.bin', 'alias.bin')]
        for task in pending:
            task.result(timeout=120)
    for name in ('payload.bin', 'alias.bin'):
        with (root / name).open('r+b', buffering=0) as reader:
            os.fsync(reader.fileno())
            reader.seek(713)
            if reader.read(len(PATCH)) != PATCH:
                raise ValueError('Concurrent alias writes changed final bytes')
    if (root / 'payload.bin').stat().st_mtime_ns != (root / 'alias.bin').stat().st_mtime_ns:
        raise ValueError('Hard-link aliases reported different modification times')
    print('Hard-link buffered/direct writes kept both caches and read-only views coherent, honored alias locks, and passed concurrent open/close/write stress.', flush=True)
