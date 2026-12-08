"""Dispose only explicitly identified, run-owned VM images after guest shutdown.

Callers must supply the relative names of outputs they created, never inputs or
shared base disks. No globbing, recursive deletion, image hashing, or VM control
is performed here. The caller must first confirm that its guest has stopped.
"""
from pathlib import Path, PureWindowsPath
import ctypes
import json
import os
import stat
import time


def _plain(path, *, directory=False):
    info = path.lstat()
    if stat.S_ISLNK(info.st_mode) or getattr(info, 'st_file_attributes', 0) & 0x400:
        raise ValueError(f'Refusing a symlink or reparse point during image cleanup: {path}')
    expected = stat.S_ISDIR if directory else stat.S_ISREG
    if not expected(info.st_mode):
        raise ValueError(f'Unexpected file type during image cleanup: {path}')
    if not directory and info.st_nlink != 1:
        raise ValueError(f'Refusing an image with multiple hard links: {path}')
    return info


def validate_run_directory(run_directory):
    """Return an absolute existing directory with no reparse-point ancestors."""
    root = Path(run_directory).absolute()
    if root == Path(root.anchor):
        raise ValueError('A filesystem root cannot be an image cleanup directory')
    for ancestor in reversed((root, *root.parents)):
        _plain(ancestor, directory=True)
    if root.resolve() != root:
        raise ValueError('The run directory does not resolve to its literal path')
    return root


def _owned_path(root, relative):
    if not isinstance(relative, str):
        raise ValueError('Owned image names must be relative strings')
    pieces = relative.replace('\\', '/').split('/')
    windows = PureWindowsPath(relative)
    if windows.drive or windows.root or any(piece in ('', '.', '..') or ':' in piece for piece in pieces):
        raise ValueError(f'Image cleanup requires a bounded relative name: {relative!r}')
    candidate = root.joinpath(*pieces)
    if candidate.suffix.lower() not in ('.raw', '.vhd', '.qcow2', '.iso') and candidate.name.lower() != 'uefi-vars.fd':
        raise ValueError(f'The owned path is not a disposable VM image or UEFI vars file: {relative}')
    for parent in reversed(candidate.parent.relative_to(root).parents):
        if parent != Path('.'):
            try:
                _plain(root / parent, directory=True)
            except FileNotFoundError:
                return candidate
    if candidate.parent != root:
        try:
            _plain(candidate.parent, directory=True)
        except FileNotFoundError:
            return candidate
    if not candidate.resolve().is_relative_to(root):
        raise ValueError(f'Image cleanup path escapes the run directory: {relative}')
    return candidate


def run_guest_stopped(run_directory, *, never_started=False):
    """Positively confirm a recorded guest process has exited, without stopping it.

    Missing monitor metadata is accepted only when the caller can establish that
    no guest was launched. An inaccessible or live/reused PID is conservative:
    images must be retained until shutdown can be confirmed.
    """
    root = validate_run_directory(run_directory)
    monitor = root / 'monitor.json'
    try:
        _plain(monitor)
        record = json.loads(monitor.read_text())
        pid = record['pid']
        if type(pid) is not int or not 1 <= pid <= 0xffffffff:
            return False
    except FileNotFoundError:
        return bool(never_started)
    except (OSError, ValueError, KeyError, TypeError):
        return False
    if os.name != 'nt':
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return True
        except PermissionError:
            return False
        except (OSError, OverflowError):
            return False
        return False
    kernel = ctypes.WinDLL('kernel32', use_last_error=True)
    kernel.OpenProcess.argtypes = [ctypes.c_ulong, ctypes.c_int, ctypes.c_ulong]
    kernel.OpenProcess.restype = ctypes.c_void_p
    kernel.WaitForSingleObject.argtypes = [ctypes.c_void_p, ctypes.c_ulong]
    kernel.WaitForSingleObject.restype = ctypes.c_ulong
    kernel.CloseHandle.argtypes = [ctypes.c_void_p]
    handle = kernel.OpenProcess(0x00100000, False, pid)  # SYNCHRONIZE, no mutation rights.
    if not handle:
        return ctypes.get_last_error() == 87  # ERROR_INVALID_PARAMETER: no such PID.
    try:
        return kernel.WaitForSingleObject(handle, 0) == 0  # WAIT_OBJECT_0.
    finally:
        kernel.CloseHandle(handle)


def stop_owned_guest(run_directory, expected_images, *, never_started=False):
    """Request QMP quit only after exact run-owned disk identities match.

    The caller must own this guest launch. Unknown processes/monitors are never
    terminated. A false result means cleanup must retain images and report why.
    """
    root = validate_run_directory(run_directory)
    if run_guest_stopped(root, never_started=never_started):
        return True
    expected = {_owned_path(root, name).as_posix().casefold() for name in expected_images}
    if len(expected) < 2:
        return False
    try:
        record = json.loads((root / 'monitor.json').read_text())
        port = record['port']
        if type(port) is not int or not 1 <= port <= 65535:
            return False
        import qemu_lab as lab
        with lab.monitor(port) as qmp:
            if qmp('query-name').get('name') != 'Ext4Win-Lab':
                return False
            names = set()
            def visit(value):
                if isinstance(value, dict):
                    for child in value.values():
                        visit(child)
                elif isinstance(value, list):
                    for child in value:
                        visit(child)
                elif isinstance(value, str):
                    if value.startswith('json:'):
                        visit(json.loads(value[5:]))
                    names.add(value.removeprefix('file:').replace('\\', '/').casefold())
            visit(qmp('query-block'))
            if not expected.issubset(names):
                return False
            qmp('quit')
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            if run_guest_stopped(root):
                return True
            time.sleep(0.1)
    except (OSError, ValueError, KeyError, TypeError, RuntimeError):
        return False
    return False


def dispose_run_images(run_directory, owned_names, *, keep_images=False):
    """Unlink exact owned image names, returning counts and sizes without hashing.

    Validation is completed for every supplied path before the first deletion.
    Missing files are harmless. Directories, hard links and reparse points are
    refused; a failed validation never deletes an earlier path in the list.
    """
    root = validate_run_directory(run_directory)
    names = list(owned_names)
    if len(set(name.casefold() for name in names if isinstance(name, str))) != len(names):
        raise ValueError('Owned image names must be unique strings')
    images, missing = [], []
    for name in names:
        path = _owned_path(root, name)
        try:
            info = _plain(path)
        except FileNotFoundError:
            missing.append(name)
            continue
        images.append((name, path, info))
    deleted = []
    if not keep_images:
        for name, path, previous in images:
            validate_run_directory(root)
            current = _plain(_owned_path(root, name))
            if (current.st_dev, current.st_ino, current.st_size) != (previous.st_dev, previous.st_ino, previous.st_size):
                raise ValueError(f'Owned image changed during cleanup: {name}')
            path.unlink()
            deleted.append({'name': name, 'bytes': previous.st_size})
    remaining = []
    for name, path, _ in images:
        try:
            info = _plain(path)
        except FileNotFoundError:
            continue
        remaining.append({'name': name, 'bytes': info.st_size})
    return {'policy': 'keep-images' if keep_images else 'dispose',
            'deleted_count': len(deleted), 'remaining_count': len(remaining),
            'deleted_bytes': sum(item['bytes'] for item in deleted),
            'remaining_bytes': sum(item['bytes'] for item in remaining),
            'missing_count': len(missing), 'deleted': deleted, 'remaining': remaining,
            'missing': missing}
