# Legacy group-descriptor checksums

Native writable admission supports existing ext4 filesystems with `gdt_csum`
(`uninit_bg`) and standard 32-byte or 64-byte group descriptors. This preserves
the format's CRC16 descriptor checksums. It does not change filesystem features.
It does not add the bitmap, inode, directory or superblock checksums provided
by `metadata_csum`.

The writer verifies descriptor checksums and counter bounds. Before allocating
an inode on this profile, it checks the inode bitmap's population against the
descriptor's free-inode count. Allocation and freeing update the relevant
counter and descriptor checksum in the same JBD2 transaction. Inode allocation
also advances the unused inode-table count.

Groups marked with an uninitialized inode or block bitmap remain untouched.
The driver can therefore report insufficient space when only skipped groups
have free capacity. It does not run Linux's lazy initialization. Larger legacy
descriptors and contradictory checksum feature combinations remain read-only.
Writable admission still requires the existing journal, orphan, feature and
storage checks.

`python tests/gdt_csum.py` runs isolated production mutation code against
temporary Linux-created 32 MiB images. It checks both descriptor sizes,
checksum and bitmap-count refusals, skipped groups, allocation and freeing,
and stock e2fsprogs replay of committed transactions interrupted before their
first checkpoint. It removes its images on completion and retains the report
under `build/gdt-check/results.json`. These host adapter tests do not replace
mounted Windows driver tests.
