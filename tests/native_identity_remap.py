"""Untimed same-token fresh-open checks around administrator-driven UID unmap/remap."""
import argparse
import json
import os
from pathlib import Path
import sys
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
from native_smallfile_bench import WindowsFiles, disposable_guest, is_elevated


def wait(path):
    deadline = time.monotonic() + 60
    while not path.is_file():
        if time.monotonic() > deadline:
            raise TimeoutError(f'No controller signal: {path.name}')
        time.sleep(.025)


def publish(path, value):
    temporary = path.with_suffix('.tmp')
    temporary.write_text(json.dumps(value, indent=2))
    temporary.replace(path)


def check(path, allowed, backend=None):
    backend = backend or WindowsFiles()
    errors = []
    for _ in range(8):
        handle, error = backend.open(path)
        if error is not None:
            if allowed or error != 5:
                raise OSError(f'Unexpected CreateFileW error {error}, allowed={allowed}')
            errors.append(error)
            continue
        try:
            if not allowed:
                raise AssertionError('CreateFileW granted a fresh open after UID unmap.')
            used, error = backend.read(handle)
            if error is not None or bytes(backend.data(used)) != b'owner\n':
                raise AssertionError('Fresh mapped read returned different owner bytes.')
        finally:
            error = backend.close(handle)
            if error is not None:
                raise OSError(f'CloseHandle failed with Win32 error {error}')
    return dict(allowed=allowed, opens=8, access_denied=errors, pid=os.getpid())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('exchange', type=Path)
    args = parser.parse_args()
    if not disposable_guest() or is_elevated() is not False:
        raise RuntimeError('This probe requires the identified disposable guest and a limited token.')
    exchange = args.exchange.resolve()
    if not exchange.is_relative_to(Path(r'C:\Ext4Lab\bench-reports').resolve()):
        raise ValueError('Probe IPC must remain in the disposable report directory.')
    path = Path(r'R:\private\owner.txt')
    phases = [check(path, True)]
    publish(exchange / 'mapped-ready.json', phases[-1])
    wait(exchange / 'unmapped.signal')
    phases.append(check(path, False))
    publish(exchange / 'unmapped-ready.json', phases[-1])
    wait(exchange / 'remapped.signal')
    phases.append(check(path, True))
    result = dict(pid=os.getpid(), elevated=False, phases=phases, passed=True,
                  semantics='fresh opens only; no existing handle was revoked')
    publish(exchange / 'result.json', result)
    print('Same limited process: warm mapped access, unmap ACCESS_DENIED, remap access restored.')


if __name__ == '__main__':
    main()
