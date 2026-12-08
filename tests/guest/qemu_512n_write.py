"""Run the ordinary native-write workload on an explicitly reported 512n disk."""
import qemu_lab as lab
from qemu_write_lab import main

if __name__ == '__main__':
    original = lab.drive
    def drive(path, fmt, id, slot, optical=False, boot=None):
        args = original(path,fmt,id,slot,optical,boot)
        if id == 'fixture':
            args[-1] = args[-1].replace('physical_block_size=4096','physical_block_size=512')
        return args
    lab.drive = drive
    try:
        main()
    finally:
        lab.drive = original
