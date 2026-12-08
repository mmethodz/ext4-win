"""RESEARCH ONLY: noncanonical ext4 last-mounted padding CRC compensation.

This is not a production encoder or permission to admit writable 512n media.
It preserves the original naturally valid checksum and the complete second
512-byte half while correcting four unused bytes after an existing NUL in
s_last_mounted. The visible old/candidate mount paths must remain identical.
"""
import struct
from journal_replay import crc32c

PATCH = 196


def neutral(old, candidate):
    old, candidate = bytes(old), bytearray(candidate)
    if len(old) != 1024 or len(candidate) != 1024:
        raise ValueError('Expected exactly one 1024-byte ext4 superblock')
    target, = struct.unpack_from('<I', old, 1020)
    if crc32c(old[:1020]) != target:
        raise ValueError('Original primary checksum is invalid')
    if candidate[512:1020] != old[512:1020]:
        raise ValueError('Candidate alters a second-half superblock field')
    old_path, new_path = old[136:196], bytes(candidate[136:196])
    if b'\0' not in old_path or b'\0' not in new_path or old_path.split(b'\0')[0] != new_path.split(b'\0')[0]:
        raise ValueError('Compensation requires identical visible paths ending before reserved test padding')
    candidate[PATCH:PATCH + 4] = bytes(4)
    zero = bytearray(1020)
    initial = crc32c(zero)
    basis = [None] * 32
    for bit in range(32):
        sample = bytearray(zero)
        sample[PATCH + bit // 8] ^= 1 << (bit % 8)
        value, mask = crc32c(sample) ^ initial, 1 << bit
        while value:
            pivot = value.bit_length() - 1
            if basis[pivot] is None:
                basis[pivot] = value, mask
                break
            value ^= basis[pivot][0]
            mask ^= basis[pivot][1]
    if not all(basis):
        raise ValueError('CRC compensation matrix is singular')
    value, correction = crc32c(candidate[:1020]) ^ target, 0
    while value:
        pivot = value.bit_length() - 1
        value ^= basis[pivot][0]
        correction ^= basis[pivot][1]
    struct.pack_into('<I', candidate, PATCH, correction)
    candidate[1020:1024] = old[1020:1024]
    if candidate[512:] != old[512:] or crc32c(candidate[:1020]) != target:
        raise ValueError('Neutral primary update violated its invariant')
    return bytes(candidate)
