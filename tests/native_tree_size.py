"""Time a recursive Windows folder-size query using only directory handles."""
import argparse
import ctypes as C
from ctypes import wintypes as W
import json
import os
from pathlib import Path
import struct
import time


FULL_DIRECTORY_INFO = 14
ENTRY = struct.Struct('<II32xqqIII')  # FILE_FULL_DIR_INFO up to FileName
DIRECTORY = 0x10
REPARSE_POINT = 0x400


def directory_api():
    kernel = C.WinDLL('kernel32', use_last_error=True)
    kernel.CreateFileW.argtypes = [W.LPCWSTR, W.DWORD, W.DWORD, W.LPVOID, W.DWORD, W.DWORD, W.HANDLE]
    kernel.CreateFileW.restype = W.HANDLE
    kernel.GetFileInformationByHandleEx.argtypes = [W.HANDLE, C.c_int, W.LPVOID, W.DWORD]
    kernel.GetFileInformationByHandleEx.restype = W.BOOL
    kernel.CloseHandle.argtypes = [W.HANDLE]
    kernel.CloseHandle.restype = W.BOOL
    return kernel


def measure(kernel, root):
    buffer = C.create_string_buffer(64 * 1024)
    path = str(root)
    if not path.startswith('\\\\?\\'):
        path = '\\\\?\\UNC\\' + path[2:] if path.startswith('\\\\') else '\\\\?\\' + path
    pending = [path]
    files = folders = skipped = logical = allocated = queries = 0
    started = time.perf_counter_ns()
    while pending:
        directory = pending.pop()
        # FILE_LIST_DIRECTORY, full sharing, OPEN_EXISTING, BACKUP_SEMANTICS | OPEN_REPARSE_POINT
        handle = kernel.CreateFileW(directory, 1, 7, None, 3, 0x02200000, None)
        if handle == W.HANDLE(-1).value:
            raise OSError(C.get_last_error(), 'Cannot open directory', directory)
        try:
            while True:
                queries += 1
                if not kernel.GetFileInformationByHandleEx(handle, FULL_DIRECTORY_INFO, buffer, len(buffer)):
                    error = C.get_last_error()
                    if error == 18:  # ERROR_NO_MORE_FILES
                        break
                    raise OSError(error, 'Cannot enumerate directory', directory)
                offset = 0
                while True:
                    step, _, size, space, flags, name_bytes, _ = ENTRY.unpack_from(buffer, offset)
                    end = offset + ENTRY.size + name_bytes
                    if not name_bytes or name_bytes % 2 or end > len(buffer) or size < 0 or space < 0:
                        raise ValueError(f'Invalid directory entry in {directory}')
                    name = C.wstring_at(C.addressof(buffer) + offset + ENTRY.size, name_bytes // 2)
                    if name not in ('.', '..'):
                        if flags & REPARSE_POINT:
                            skipped += 1
                        elif flags & DIRECTORY:
                            if any(char in name for char in ('/', '\\', ':', '\x00')):
                                raise ValueError(f'Unaddressable Windows directory name {name!r} in {directory}')
                            pending.append(os.path.join(directory, name))
                            folders += 1
                        else:
                            files += 1
                            logical += size
                            allocated += space
                    if not step:
                        break
                    if offset + step < end or offset + step + ENTRY.size > len(buffer):
                        raise ValueError(f'Invalid next entry offset in {directory}')
                    offset += step
        finally:
            kernel.CloseHandle(handle)
    return dict(files=files, subdirectories=folders, skipped_reparse_points=skipped, logical_bytes=logical,
                reported_allocation_bytes=allocated, directory_queries=queries,
                elapsed_ms=round((time.perf_counter_ns() - started) / 1e6, 3))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('root', type=Path)
    parser.add_argument('--passes', type=int, default=3)
    parser.add_argument('--expected-files', type=int)
    parser.add_argument('--expected-bytes', type=int)
    args = parser.parse_args()
    if os.name != 'nt' or args.passes < 1:
        parser.error('Run on Windows with a positive pass count')
    root = args.root.absolute()
    if root.lstat().st_file_attributes & REPARSE_POINT or not root.is_dir():
        parser.error('Supply a directory whose root is not a reparse point')
    kernel = directory_api()
    runs = []
    for _ in range(args.passes):
        run = measure(kernel, root)
        if args.expected_files is not None and run['files'] != args.expected_files:
            raise ValueError(f'Wrong file count: {run}')
        if args.expected_bytes is not None and run['logical_bytes'] != args.expected_bytes:
            raise ValueError(f'Wrong logical byte total: {run}')
        if runs and any(run[k] != runs[0][k] for k in ('files', 'subdirectories', 'logical_bytes',
                                                       'reported_allocation_bytes', 'skipped_reparse_points')):
            raise ValueError(f'Tree totals changed between passes: {run}')
        runs.append(run)
    print(json.dumps(dict(root=str(root), api='FileFullDirectoryInfo', runs=runs)))


if __name__ == '__main__':
    main()
