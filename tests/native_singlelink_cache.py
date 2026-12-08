"""Check closed mapped pages and read-ahead against ordinary native writes."""
import mmap
import os
from concurrent.futures import ThreadPoolExecutor
from threading import Barrier


def run(root):
    from native_rw import MAPPED
    path = root / 'group.txt'
    before = path.read_bytes()
    dirty = b'dirty!'
    with path.open('r+b', buffering=0) as writer:
        with mmap.mmap(writer.fileno(), 0, access=mmap.ACCESS_WRITE) as view:
            view[1024:1030] = dirty
    # No explicit view/file flush preceded this ordinary partial-block write.
    # Its read/merge must retain the other modified bytes in the same block.
    with path.open('r+b', buffering=0) as writer:
        writer.seek(512)
        if writer.write(MAPPED) != len(MAPPED):
            raise ValueError('Closed-mapping ordinary write was short')
        writer.seek(1024)
        if writer.read(len(dirty)) != dirty:
            raise ValueError('An ordinary write discarded closed-view dirty bytes')
        writer.seek(1024)
        if writer.write(before[1024:1030]) != len(dirty):
            raise ValueError('Closed-mapping restoration was short')
        os.fsync(writer.fileno())
    start = Barrier(2)

    def reopen_reads():
        start.wait(timeout=30)
        for _ in range(160):
            with path.open('rb', buffering=0) as reader:
                if reader.read() != before:
                    raise ValueError('A concurrent single-link read returned stale bytes')

    def overwrite():
        start.wait(timeout=30)
        for _ in range(32):
            with path.open('r+b', buffering=0) as writer:
                writer.seek(512)
                if writer.write(MAPPED) != len(MAPPED):
                    raise ValueError('A concurrent single-link write was short')

    with ThreadPoolExecutor(max_workers=2) as threads:
        pending = [threads.submit(reopen_reads), threads.submit(overwrite)]
        for task in pending:
            task.result(timeout=120)
    with path.open('r+b', buffering=0) as writer:
        os.fsync(writer.fileno())
    if path.read_bytes() != before:
        raise ValueError('Single-link cache stress changed final bytes')
    print('Closed mapped dirty pages survived an ordinary write; concurrent single-link read/write/close passed.', flush=True)
