# Reported file allocation

For ordinary regular files, directory enumeration and standard, all-information,
network-open and matching Fast I/O queries report ext4 inode-accounted space:
the decoded `inode.i_blocks` count multiplied by 512 bytes. The decoder already
handles the ext4 `huge_file` feature, the high block-count field and
`EXT4_HUGE_FILE_FL` filesystem-block units.

This reflects holes and allocation beyond EOF. It may include external extended
attribute blocks and extent/indirect metadata charged to the inode. It is not a
count of unique physical blocks across a whole directory tree. Each hard-link
name reports the same inode allocation; a consumer that wants unique inode
totals must deduplicate by volume and file ID. Directory and reparse reporting
retain their previous conventions.

These reporting values do not replace the FCB/Cache Manager logical section
bound, which remains suitable for addressing a sparse file's complete logical
range. Unrepresentable allocated sizes return an error instead of wrapping.
Access checks and per-user visibility are unchanged. This correction does not
add `FileCompressionInformation`, sparse-file control operations or a promise
about a particular Explorer version's recursive-total deduplication.

`tests/allocation_reporting.py` compares the actual native inode decoder and
reporting helper with Linux `stat` on generated all-hole, partially allocated,
preallocated, dense and hard-linked files. It also checks huge-file units,
overflow, unchanged cache bounds and reparse behavior. The generated image is
deleted after metadata extraction; only small evidence files remain.
