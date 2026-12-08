"""Check native Windows write and flush acknowledgements after a lower-disk error."""
import argparse
import ctypes as C
import json
import os
from pathlib import Path
import struct
import time
import uuid

DATA = b'app durability marker\n'


def flush_diagnostics(root, disk, partition, partition_guid, *, scsi_only=False):
    """Fixed, no-data flush commands; usable only against the lab fixture in its VM."""
    import winreg
    if os.environ.get('COMPUTERNAME') != 'EXT4LAB' or C.sizeof(C.c_void_p) != 8:
        raise ValueError('Flush diagnostics require the x64 disposable guest')
    with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r'HARDWARE\DESCRIPTION\System\BIOS') as key:
        if (winreg.QueryValueEx(key, 'SystemManufacturer')[0] != 'ext4-win' or
            winreg.QueryValueEx(key, 'SystemProductName')[0] != 'Ext4Win-Lab'):
            raise ValueError('Flush diagnostics require the identified disposable VM')
    if disk is None or disk < 0 or partition is None or partition <= 0 or not partition_guid:
        raise ValueError('Missing explicit disposable fixture identity')
    expected_guid = uuid.UUID(partition_guid)
    # Read the mounted marker before issuing any pass-through command.
    if (root / 'ext4-win-fixture').read_bytes() != b'ext4-win-test-v1\n':
        raise ValueError('The selected root is not the disposable fixture')
    kernel, native = C.WinDLL('kernel32', use_last_error=True), C.WinDLL('ntdll')
    ptr, u32 = C.c_void_p, C.c_uint32
    def api(dll, name, result, *args):
        fn = getattr(dll, name); fn.restype = result; fn.argtypes = args; return fn
    create = api(kernel, 'CreateFileW', ptr, C.c_wchar_p, u32, u32, ptr, u32, u32, ptr)
    close = api(kernel, 'CloseHandle', C.c_int, ptr)
    event = api(kernel, 'CreateEventW', ptr, ptr, C.c_int, C.c_int, C.c_wchar_p)
    wait = api(kernel, 'WaitForSingleObject', u32, ptr, u32)
    class IOSB(C.Structure):
        _fields_ = [('Status', C.c_size_t), ('Information', C.c_size_t)]
    ioctl = api(native, 'NtDeviceIoControlFile', C.c_int32, ptr, ptr, ptr, ptr,
                C.POINTER(IOSB), u32, ptr, u32, ptr, u32)
    dos = api(native, 'RtlNtStatusToDosError', u32, C.c_int32)
    def request(handle, code, source, output_size):
        incoming = C.create_string_buffer(source) if source else None
        outgoing = C.create_string_buffer(output_size)
        iosb, signal = IOSB(), event(None, 1, 0, None)
        if not signal: raise C.WinError(C.get_last_error())
        try:
            status = ioctl(handle, signal, None, None, C.byref(iosb), code,
                           incoming, len(source), outgoing, output_size)
            returned = status & 0xffffffff
            if returned == 0x103:
                if wait(signal, 0xffffffff): raise ValueError('Native flush wait failed')
                status = C.c_int32(iosb.Status & 0xffffffff).value
            row = {'ntstatus': f'0x{status & 0xffffffff:08x}',
                   'initial_ntstatus': f'0x{returned:08x}',
                   'win32': dos(status), 'returned': iosb.Information}
            return row, outgoing.raw
        finally: close(signal)
    def require(handle, code, size):
        row, raw = request(handle, code, b'', size)
        if row['ntstatus'] != '0x00000000' or row['returned'] < size:
            raise ValueError('Fixture identity query failed: ' + json.dumps(row))
        return raw
    class Ata(C.Structure):
        _fields_ = [('Length', C.c_uint16), ('AtaFlags', C.c_uint16),
                    ('PathId', C.c_ubyte), ('TargetId', C.c_ubyte), ('Lun', C.c_ubyte), ('Reserved', C.c_ubyte),
                    ('DataTransferLength', u32), ('TimeOutValue', u32), ('Reserved2', u32),
                    ('DataBufferOffset', C.c_size_t), ('PreviousTaskFile', C.c_ubyte * 8),
                    ('CurrentTaskFile', C.c_ubyte * 8)]
    class Scsi(C.Structure):
        _fields_ = [('Length', C.c_uint16), ('ScsiStatus', C.c_ubyte), ('PathId', C.c_ubyte),
                    ('TargetId', C.c_ubyte), ('Lun', C.c_ubyte), ('CdbLength', C.c_ubyte),
                    ('SenseInfoLength', C.c_ubyte), ('DataIn', C.c_ubyte), ('DataTransferLength', u32),
                    ('TimeOutValue', u32), ('DataBufferOffset', C.c_size_t), ('SenseInfoOffset', u32),
                    ('Cdb', C.c_ubyte * 16)]
    assert C.sizeof(Ata) == 48 and C.sizeof(Scsi) == 56
    paths = (('partition', fr'\\?\GLOBALROOT\Device\Harddisk{disk}\Partition{partition}'),
             ('disk', fr'\\.\PhysicalDrive{disk}'))
    report = {'disk': disk, 'partition': partition, 'partition_guid': str(expected_guid),
              'commands': ('fixed no-data SCSI SYNCHRONIZE CACHE(10)' if scsi_only else
                           'fixed no-data ATA E7/EA and SCSI SYNCHRONIZE CACHE(10)'), 'paths': []}
    handles = []
    try:
        # Validate both handles and the full GPT identity before either receives a command.
        for kind, path in paths:
            handle = create(path, 0xc0000000, 3, None, 3, 0, None)
            if handle == ptr(-1).value: raise C.WinError(C.get_last_error())
            handles.append((kind, path, handle))
            number = struct.unpack('<III', require(handle, 0x002d1080, 12))
            if number[1] != disk or (kind == 'partition' and number[2] != partition):
                raise ValueError('Storage device identity mismatch')
            if kind == 'partition':
                part = require(handle, 0x00070048, 144)
                if (struct.unpack_from('<I', part)[0] != 1 or
                    struct.unpack_from('<qqI', part, 8) != (1048576, 67108864, partition) or
                    uuid.UUID(bytes_le=part[32:48]) != uuid.UUID('0fc63daf-8483-4772-8e79-3d69d8477de4') or
                    uuid.UUID(bytes_le=part[48:64]) != expected_guid):
                    raise ValueError('GPT fixture partition identity mismatch')
            elif struct.unpack('<q', require(handle, 0x0007405c, 8))[0] != 69632000:
                raise ValueError('Unexpected disposable fixture disk length')
        for kind, path, handle in handles:
            result = {'kind': kind, 'path': path, 'probes': []}
            query, raw = request(handle, 0x002d1400, struct.pack('<III', 4, 0, 0), 1024)
            if query['ntstatus'] == '0x00000000' and query['returned'] >= 27:
                query['descriptor'] = dict(zip(('version','size','type','enabled','changeable','write_through'),
                                                struct.unpack_from('<6I', raw)))
                query['descriptor'].update(flush_supported=raw[24], power_protection=raw[25], nv_cache=raw[26])
            query['operation'] = 'write_cache_property'; result['probes'].append(query)
            for command, flags in (() if scsi_only else ((0xe7, 1), (0xea, 9))):
                ata = Ata(); ata.Length = C.sizeof(Ata); ata.AtaFlags = flags
                ata.TimeOutValue = 60; ata.CurrentTaskFile[6] = command
                row, raw = request(handle, 0x0004d02c, bytes(ata), C.sizeof(Ata))
                reply = Ata.from_buffer_copy(raw)
                row.update(operation=f'ata_flush_{command:02x}', flags=flags,
                           registers_returned=row['returned'] >= 48,
                           ata_status=reply.CurrentTaskFile[6], ata_error=reply.CurrentTaskFile[0],
                           current_taskfile=list(reply.CurrentTaskFile), previous_taskfile=list(reply.PreviousTaskFile),
                           length=reply.Length, data_transfer_length=reply.DataTransferLength)
                result['probes'].append(row)
            scsi = Scsi(); scsi.Length = C.sizeof(Scsi); scsi.CdbLength = 10
            scsi.SenseInfoLength = 32; scsi.SenseInfoOffset = 56; scsi.DataIn = 2
            scsi.TimeOutValue = 60; scsi.Cdb[0] = 0x35
            row, raw = request(handle, 0x0004d004, bytes(scsi) + bytes(32), 88)
            reply = Scsi.from_buffer_copy(raw[:56]); sense = raw[56:88]
            row.update(operation='scsi_synchronize_cache_10', scsi_status=reply.ScsiStatus,
                       sense_returned=row['returned'] > 56, sense_hex=sense.hex(),
                       sense_key=sense[2] & 15 if row['returned'] > 58 else None,
                       asc=sense[12] if row['returned'] > 68 else None,
                       ascq=sense[13] if row['returned'] > 69 else None)
            result['probes'].append(row)
            report['paths'].append(result)
            print('APP_FAULT_FLUSH_PROBE ' + json.dumps(result), flush=True)
        return report
    finally:
        for _, _, handle in handles: close(handle)


def run(root, expected, disk=None, partition=None, partition_guid=None):
    kernel = C.WinDLL('kernel32', use_last_error=True)
    def api(name, result, *args):
        fn = getattr(kernel, name); fn.restype = result; fn.argtypes = args; return fn
    ptr, u32 = C.c_void_p, C.c_uint32
    create = api('CreateFileW', ptr, C.c_wchar_p, u32, u32, ptr, u32, u32, ptr)
    seek = api('SetFilePointerEx', C.c_int, ptr, C.c_int64, ptr, u32)
    write = api('WriteFile', C.c_int, ptr, ptr, u32, ptr, ptr)
    flush = api('FlushFileBuffers', C.c_int, ptr)
    close = api('CloseHandle', C.c_int, ptr)
    handle = create(str(root / 'private/owner.txt'), 0xc0000000, 7, None, 3, 0x80, None)
    if handle == ptr(-1).value: raise C.WinError(C.get_last_error())
    rows = []
    def flush_one(name):
        C.set_last_error(0)
        ok = bool(flush(handle)); error = C.get_last_error()
        row = {'operation': name, 'success': ok, 'error': error}
        rows.append(row); print('APP_FAULT_STEP ' + json.dumps(row), flush=True)
        return ok
    def write_one(name, data):
        used = u32(); buffer = C.create_string_buffer(data)
        C.set_last_error(0)
        ok = bool(write(handle, buffer, len(data), C.byref(used), None)); error = C.get_last_error()
        row = {'operation': name, 'success': ok, 'error': error, 'bytes': used.value}
        rows.append(row); print('APP_FAULT_STEP ' + json.dumps(row), flush=True)
        return ok, used.value
    try:
        if not flush_one('initial_flush'): raise ValueError('The fixture failed before the selected application fault')
        if not seek(handle, 6, None, 0): raise C.WinError(C.get_last_error())
        if expected == 'journal-flush':
            print('APP_FAULT_ARM_FLUSH', flush=True)
            time.sleep(15)
        written, used = write_one('write', DATA)
        flushed = flush_one('application_flush')
        if written or used or flushed:
            print('APP_FAULT_UNEXPECTED_ACK', flush=True)
            diagnostics = None
            try: diagnostics = flush_diagnostics(root, disk, partition, partition_guid)
            except Exception as error: diagnostics = {'probe_error': repr(error)}
            print('APP_FAULT_DIAGNOSTIC_REPORT ' + json.dumps({'expected_fault': expected,
                  'unexpected_ack': True, 'steps': rows, 'diagnostics': diagnostics}), flush=True)
            time.sleep(5)
            raise ValueError('The failed transaction received a successful write or flush acknowledgement')
        again, used = write_one('write_after_error', b'forbidden after error\n')
        if again or used or flush_one('flush_after_error'):
            raise ValueError('The volume admitted work after an uncertain durability result')
        print('APP_FAULT_REPORT ' + json.dumps({'expected_fault': expected, 'steps': rows}), flush=True)
    finally: close(handle)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('root', type=Path)
    parser.add_argument('--expect', choices=('commit-write','journal-flush'), required=True)
    parser.add_argument('--disk', type=int)
    parser.add_argument('--partition', type=int)
    parser.add_argument('--partition-guid')
    args = parser.parse_args()
    run(args.root, args.expect, args.disk, args.partition, args.partition_guid)
