"""Check Windows extent assembly across data, holes, and a partial final block."""
import mmap


def check(path, expected):
    # Each new handle requests ranges whose buffer offsets differ from the
    # sparse file's logical offsets, including starts in the middle of a hole.
    for offset, length in ((0, len(expected)), (97, 44), (4090, 8200),
                           (4096, 4096), (8192, 4096), (12280, 512), (12305, 7)):
        with path.open("rb", buffering=0) as stream:
            stream.seek(offset)
            actual = stream.read(length)
        if actual != expected[offset:offset + length]:
            raise ValueError(f"Sparse native read differs at {offset}, length {length}")
    with path.open("rb", buffering=0) as stream, mmap.mmap(stream.fileno(), 0, access=mmap.ACCESS_READ) as view:
        if view[:] != expected:
            raise ValueError("Mapped sparse native read returned different data")
    from read_fixture import direct_read
    for offset in (0, 4096, 8192, 12288):
        if direct_read(path, offset) != expected[offset:offset + 4096]:
            raise ValueError(f"Unbuffered sparse native read differs at {offset}")
    print("Sparse cached, mapped, and aligned direct reads matched across holes.", flush=True)
