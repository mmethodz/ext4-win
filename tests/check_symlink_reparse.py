"""Exercise actual symlink decoder/query code with host allocation/I/O adapters.

No device, mounted driver or disk image is used. Linux payloads and inode layout
cases are supplied as bytes. The separately mounted guest tests storage reads.
"""
import ctypes as C
import json
from pathlib import Path
import struct

from build_symlink_host import build_host

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / 'build/symlink-reparse-check'
SUCCESS = 0
INVALID = 0xC0000278
TOO_SMALL = 0xC0000023
NO_REPARSE = 0xC0000275
CORRUPT = 0xC0000032


def main():
    dll = C.CDLL(str(build_host()))
    u32, u64, ptr = C.c_uint32, C.c_uint64, C.c_void_p
    dll.TestDecode.restype = u32
    dll.TestDecode.argtypes = [ptr,u32,u32,u64,u64,u32,u32,u32,u32,u32,ptr,u32,ptr]
    dll.TestReparse.restype = u32
    dll.TestReparse.argtypes = [ptr,u32,u32,u32,C.c_wchar_p,ptr,u32,ptr]
    dll.TestMutationHandle.restype = u32
    dll.TestMutationHandle.argtypes = [u32,u32,u32,ptr]
    dll.TestVolumeFallback.restype = u32
    dll.TestVolumeFallback.argtypes = [u32,u32,u32,ptr,u32,ptr]
    results = []

    def decode(name, payload, expected=SUCCESS, result=None, flags=0, blocks=None,
               acl=0, block_size=4096, incompat=0, short=0, read_status=0, fail=0):
        source = C.create_string_buffer(payload)
        output = C.create_string_buffer(16384)
        metrics = (u32*4)()
        if blocks is None: blocks = 0 if len(payload) < 60 else block_size//512
        status = dll.TestDecode(source,len(payload),flags,blocks,acl,block_size,incompat,
                                short,read_status,fail,output,len(output),metrics)
        if status != expected: raise ValueError(f'{name}: 0x{status:08x}, expected0x{expected:08x}')
        if metrics[2:] != [1,0]: raise ValueError(f'{name}: inode mutation or pool leak {list(metrics)}')
        if status == SUCCESS:
            value = output.raw[:metrics[0]].decode('utf-16-le')
            if value != result: raise ValueError(f'{name}: unexpected target {value!r}')
        elif metrics[0]: raise ValueError(f'{name}: failed target was published')
        results.append(dict(name=name,status=f'0x{status:08x}',reads=metrics[1],inode_unchanged=True,pool_balanced=True))

    decode('fast-relative',b'usr/bin',result='usr\\bin')
    decode('fast-absolute',b'/usr/lib',result='\\usr\\lib')
    decode('unicode', 'usr/日本/ä'.encode(), result='usr\\日本\\ä')
    decode('dot-components',b'../usr/./bin',result='..\\usr\\.\\bin')
    decode('root',b'/',result='\\')
    decode('fast-59-byte-boundary',b'a'*59,result='a'*59)
    decode('slow-60-byte-boundary',b'a'*60,result='a'*60)
    decode('slow-max-4095',b'a'*4095,result='a'*4095)
    decode('external-ea-fast',b'usr/lib',blocks=8,acl=77,result='usr\\lib')
    decode('ea-inode-fast',b'usr/bin',blocks=8,incompat=0x400,result='usr\\bin')
    decode('empty',b'',expected=INVALID)
    decode('too-long',b'a'*4096,expected=INVALID)
    decode('fast-size-60',b'a'*60,blocks=0,expected=INVALID)
    decode('fast-extents',b'usr/bin',flags=0x80000,expected=INVALID)
    decode('inline-data',b'usr/bin',flags=0x10000000,expected=INVALID)
    decode('encrypted',b'usr/bin',flags=0x800,expected=INVALID)
    decode('short-read',b'a'*60,short=1,expected=CORRUPT)
    decode('device-failure',b'a'*60,read_status=0xC0000185,expected=0xC0000185)
    decode('inconsistent-ea-blocks',b'usr/bin',blocks=0,acl=77,expected=CORRUPT)
    decode('slow-larger-than-block',b'a'*1024,block_size=1024,expected=INVALID)
    for payload in (b'a\x00b',b'a\x01b',b'a\x7fb',b'C:/host',b'\\??\\C:',b'\\\\server',
                    b'a:b',b'a*b',b'a?b',b'a"b',b'a<b',b'a>b',b'a|b'):
        decode('unsafe-'+payload.hex(),payload,expected=INVALID)
    # RtlUTF8ToUnicodeN reports malformed Unicode without publishing a target.
    for payload in (b'\xff',b'\xc0\xaf',b'\xed\xa0\x80',b'\xf4\x90\x80\x80'):
        decode('invalid-utf8-'+payload.hex(),payload,expected=0xC0000033)
    decode('first-allocation-failure',b'usr/bin',fail=1,expected=0xC000009A)
    decode('second-allocation-failure',b'usr/bin',fail=2,expected=0xC000009A)

    def query(name,payload,volume='R:',nofollow=1,capacity=16384,status=SUCCESS,
              substitute=None,print_name=None,relative=True):
        source = C.create_string_buffer(payload)
        output = C.create_string_buffer(b'\xa5' * 17000)
        metrics = (u32*3)()
        actual = dll.TestReparse(source,len(payload),0 if len(payload)<60 else 8,nofollow,
                                 volume,output,capacity,metrics)
        if actual != status or metrics[1] or metrics[2] != status:
            raise ValueError(f'{name}: badstatus/completion/pool{actual:08x}/{list(metrics)}')
        if actual == SUCCESS:
            tag,size,reserved,so,sl,po,pl,flags = struct.unpack_from('<IHHHHHHI',output.raw)
            if (tag,size,reserved,flags) != (0xA000000C,metrics[0]-8,0,int(relative)):
                raise ValueError('Bad reparse header')
            if output.raw[20+so:20+so+sl].decode('utf-16-le') != substitute:
                raise ValueError('Bad substitute name')
            if output.raw[20+po:20+po+pl].decode('utf-16-le') != print_name:
                raise ValueError('Bad print name')
        elif metrics[0] or output.raw[:capacity] != b'\xa5'*capacity:
            raise ValueError('Failure wrote output or published an invalid byte count')
        if output.raw[capacity:17000] != b'\xa5'*(17000-capacity):
            raise ValueError('Reparse output overflow')
        results.append(dict(name=name,status=f'0x{actual:08x}',bytes=metrics[0],pool_balanced=True))

    query('relative-query',b'usr/bin',substitute='usr\\bin',print_name='usr\\bin')
    query('absolute-drive-query',b'/usr/lib',substitute='\\??\\R:\\usr\\lib',print_name='\\usr\\lib',relative=False)
    query('absolute-nt-volume-query',b'/usr/lib',volume='\\??\\Volume{123}',
          substitute='\\??\\Volume{123}\\usr\\lib',print_name='\\usr\\lib',relative=False)
    query('absolute-temporary-volume-query',b'/usr/lib',volume=None,
          substitute='\\??\\GLOBALROOT\\Device\\Ext4HostVolume\\usr\\lib',print_name='\\usr\\lib',relative=False)
    query('no-follow-required',b'usr/bin',nofollow=0,status=NO_REPARSE)
    for kind,label in ((1,'raw-volume'),(2,'control'),(3,'bad-ccb'),(4,'bad-fcb-size'),
                       (5,'mismatched-fileobject'),(6,'missing-fileobject')):
        query('query-'+label,b'usr/bin',nofollow=(kind<<4)|1,status=NO_REPARSE)
    for capacity in (0,1,7,19,20,33):
        query('short-output-'+str(capacity),b'usr/bin',capacity=capacity,status=TOO_SMALL)
    query('exact-output',b'usr/bin',capacity=34,substitute='usr\\bin',print_name='usr\\bin')
    query('long-relative-query',b'a'*4095,substitute='a'*4095,print_name='a'*4095)
    query('bad-query-payload',b'C:/host',status=INVALID)
    fallback_cases = [(f'missing-name-{code:08x}',0,code,0,0) for code in
                      (0xC000000F,0xC0000034,0xC000003A,0xC0000225)]
    fallback_cases += [(label,scenario,0xC0000034,0,expected) for label,scenario,expected in (
        ('removed',1,0xC000026E),('unmounted',2,0xC000026E),('dismounting',3,0xC000026E),
        ('unowned-letter',4,0xC0000034),('unassigned-letter',5,0xC0000034),
        ('invalid-letter',6,0xC0000034),('missing-real-device',7,0xC0000034),
        ('device-namespace-rejected',8,0xC0000034),('object-query-failure',9,0xC0000185),
        ('failed-volume-buffer-freed',10,0))]
    fallback_cases += [('mountmgr-success-no-fallback',0,0,0,0),
                       ('unrelated-error-no-fallback',0,0xC0000022,0,0xC0000022),
                       ('object-allocation-failure',0,0xC0000034,1,0xC000009A),
                       ('result-allocation-failure',0,0xC0000034,2,0xC000009A)]
    for label,scenario,mount_status,fail,expected in fallback_cases:
        output = C.create_string_buffer(1024)
        metrics = (u32*5)()
        status = dll.TestVolumeFallback(scenario,mount_status,fail,output,len(output),metrics)
        if status != expected or metrics[1] or metrics[4]:
            raise ValueError(f'{label}: status/lock/pool{status:08x}/{list(metrics)}')
        if status == SUCCESS:
            value = output.raw[:metrics[0]].decode('utf-16-le')
            target = 'R:' if mount_status == 0 else '\\??\\GLOBALROOT\\Device\\Ext4HostVolume'
            if value != target: raise ValueError(f'{label}: bad volume target{value!r}')
        elif metrics[0]:
            raise ValueError('Failed fallback published a partial name')
        if mount_status in (0,0xC0000022) and (metrics[2] or metrics[3]):
            raise ValueError('Fallback ran for a successful or unrelated-error MountMgr result')
        results.append(dict(name='volume-fallback-'+label,status=f'0x{status:08x}',
                            locked_device_queries=metrics[3],pool_balanced=True))
    for request in (0,1):
        for kind,label,expected in ((1,'raw-volume',NO_REPARSE),(2,'control',0xC0000010),
                                    (3,'bad-ccb',NO_REPARSE)):
            for mode in (0,1,2):
                metrics = (u32*3)()
                status = dll.TestMutationHandle(request,kind,mode,metrics)
                if status != expected or list(metrics) != [expected,0,0]:
                    raise ValueError(f'Unsafe mutation dispatch {request}/{label}/{mode}: {status:08x}, {list(metrics)}')
                results.append(dict(name=f'mutation-{request}-{label}-{mode}',status=f'0x{status:08x}',
                                    no_reads_or_allocations=True))
        for mode,expected in ((1,0xC00000A2),(2,0xC00000BB)):
            metrics = (u32*3)()
            status = dll.TestMutationHandle(request,0,mode,metrics)
            if status != expected or list(metrics) != [expected,0,0]:
                raise ValueError('Unsafe native/read-only file mutation dispatch')
            results.append(dict(name=f'mutation-{request}-file-{mode}',status=f'0x{status:08x}',
                                no_reads_or_allocations=True))
    (OUT / 'report.json').write_text(json.dumps(dict(passed=True,cases=results,
        source='production fsctl.c target decoder and GET_REPARSE_POINT, production UTF8 converter',
        adapters='heap, volume-name query, symlink block read, IRP completion',
        full_fsctl_kernel_compile=True,disk_images_created=False,installed_driver=False),indent=2))
    print(f'{len(results)} actual-source symlink and reparse cases passed; fsctl kernel compilation passed.')


if __name__ == '__main__':
    main()
