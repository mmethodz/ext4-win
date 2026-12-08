"""Verify native share modes and byte locks across existing ext4 hard links."""
import ctypes as C


def run(root):
    kernel = C.WinDLL("kernel32", use_last_error=True)
    pointer, u32 = C.c_void_p, C.c_uint32

    def api(name, result, *arguments):
        function = getattr(kernel, name)
        function.restype, function.argtypes = result, arguments
        return function

    class Overlapped(C.Structure):
        _fields_ = [("internal", C.c_size_t), ("high", C.c_size_t),
                    ("offset", u32), ("offset_high", u32), ("event", pointer)]

    create = api("CreateFileW", pointer, C.c_wchar_p, u32, u32, pointer, u32, u32, pointer)
    close = api("CloseHandle", C.c_int, pointer)
    lock = api("LockFileEx", C.c_int, pointer, u32, u32, u32, u32, pointer)
    unlock = api("UnlockFileEx", C.c_int, pointer, u32, u32, u32, pointer)
    read = api("ReadFile", C.c_int, pointer, pointer, u32, pointer, pointer)
    invalid = pointer(-1).value

    def opened(name, share):
        handle = create(str(root / name), 0x80000000, share, None, 3, 0, None)
        if handle == invalid:
            raise C.WinError(C.get_last_error())
        return handle

    first = opened("payload.bin", 0)
    try:
        other = create(str(root / "alias.bin"), 0x80000000, 7, None, 3, 0, None)
        if other != invalid:
            close(other)
            raise ValueError("An alias bypassed the source's exclusive sharing mode")
        if C.get_last_error() != 32:
            raise C.WinError(C.get_last_error())
    finally:
        close(first)

    first = opened("payload.bin", 7)
    try:
        other = opened("alias.bin", 7)
        try:
            region = Overlapped()
            if not lock(first, 3, 0, 4096, 0, C.byref(region)):
                raise C.WinError(C.get_last_error())
            try:
                used, data = u32(), C.create_string_buffer(1)
                if read(other, data, 1, C.byref(used), None):
                    raise ValueError("An alias bypassed an exclusive byte-range lock")
                if C.get_last_error() != 33:
                    raise C.WinError(C.get_last_error())
            finally:
                if not unlock(first, 0, 4096, 0, C.byref(region)):
                    raise C.WinError(C.get_last_error())
            if not read(other, data, 1, C.byref(used), None) or used.value != 1:
                raise C.WinError(C.get_last_error())
        finally:
            close(other)
    finally:
        close(first)
    print("Hard-link aliases shared native sharing modes and byte-range locks.", flush=True)
