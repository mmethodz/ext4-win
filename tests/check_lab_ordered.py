"""Compile and bound-test research512n ordered journal code, entirely in memory."""
import ctypes as C
import json
import os
from pathlib import Path
import struct
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'tools'))
import build
from journal_replay import crc32c

U32,U64,U8,I32,PTR=C.c_uint32,C.c_uint64,C.c_ubyte,C.c_int32,C.c_void_p
WRITE=C.WINFUNCTYPE(I32,PTR,U8,U64,PTR)
FLUSH=C.WINFUNCTYPE(I32,PTR)
HOME=C.WINFUNCTYPE(U8,PTR,U64)
UUID=bytes.fromhex('00112233445566778899aabbccddeeff')
BS=4096


def compiled(output, research):
    vc,sdk=build.msvc(),build.windows_sdk();wdk=build.windows_wdk(sdk)
    output.mkdir(parents=True,exist_ok=True)
    compiler=vc/'bin/Hostx64/x64';km=wdk/'Include'/build.KIT/'km'
    inc=[build.SOURCE/'include',build.SOURCE/'include/linux',km,km/'crt',sdk/'Include'/build.KIT/'shared',vc/'include']
    flags=['/nologo','/c','/O2','/Oi','/Gy','/Zl','/GS-','/D_AMD64_','/DAMD64','/D_WIN64',
        '/D_WIN32_WINNT=0x0A00','/DNTDDI_VERSION=0x0A000008','/D__KERNEL__','/DUNICODE','/D_UNICODE','/DNDEBUG','/DWINNT=1','/wd4996']
    if research:flags+=['/DEXT4_LAB_512N_SUPER=1','/DEXT4_LAB_512N_UUID={'+','.join(f'0x{x:02x}' for x in UUID)+'}']
    sources=[build.SOURCE/p for p in ('jbd2/ordered.c','mountcheck.c','ext4/super_csum.c','ext4/lab_super.c')]
    subprocess.run([compiler/'cl.exe',*flags,*[f'/I{x}' for x in inc],*sources],cwd=output,check=True)
    names=['Ext4CommitOrdered','Ext4FinishOrderedVolume','Ext4CheckpointRecoveredJournal','Ext4SetRecoveryFlag',
        'Ext4CheckAtomicGeometry','Ext4LabEncodeSuperTransition','Ext4LabSuperMatches']
    if research:names+=['Ext4LabCheckRecoveryStart','Ext4LabValidateSuperImage','Ext4LabPrepareRecoveredSuper']
    dll=output/'ordered-check.dll';lib=sdk/'Lib'/build.KIT/'um/x64'
    subprocess.run([compiler/'link.exe','/nologo','/dll','/noentry','/nodefaultlib','/opt:ref',f'/out:{dll}',
        *[f'/export:{n}' for n in names],*[output/(p.stem+'.obj') for p in sources],lib/'ntdll.lib',lib/'kernel32.lib',
        vc/'lib/x64/vcruntime.lib',vc/'lib/x64/libcmt.lib',sdk/'Lib'/build.KIT/'ucrt/x64/ucrt.lib'],cwd=output,check=True)
    # Compile actual kernel integration units too; no shared object/package output.
    subprocess.run([compiler/'cl.exe',*flags,'/kernel',*[f'/I{x}' for x in inc],
        build.SOURCE/'jbd2/volume_tx.c',build.SOURCE/'ext3/recover.c',build.SOURCE/'atomic_io.c'],cwd=output,check=True)
    return C.WinDLL(str(dll))


def superblock():
    sb=bytearray(1024)
    for offset,value in ((0,16384),(4,16384),(12,12000),(16,16370),(24,2),(28,2),(32,32768),
        (36,32768),(40,16384),(76,1),(84,11),(92,4),(96,0x2c2),(100,0x46b),(224,8)):
        struct.pack_into('<I',sb,offset,value)
    for offset,value in ((56,0xef53),(58,1),(88,256),(254,64)):
        struct.pack_into('<H',sb,offset,value)
    sb[104:120]=UUID;sb[120:136]=b'EXT4LAB512N_TEST';sb[136:141]=b'/lab\0';sb[373]=1
    return natural(sb)


def natural(sb):
    sb=bytearray(sb);struct.pack_into('<I',sb,1020,crc32c(sb[:1020]));return bytes(sb)


def journal(active=False):
    j=bytearray(BS)
    for offset,value in ((0,0xc03b3998),(4,4),(12,BS),(16,1024),(20,1),(24,10),(28,int(active)),(40,0x13),(64,1)):
        struct.pack_into('>I',j,offset,value)
    j[48:64]=UUID;j[80]=4
    struct.pack_into('>I',j,252,crc32c(j[:1024]));return bytes(j)


def configure(dll,research):
    fields=[('Context',PTR),('BlockBytes',U32),('JournalBlocks',U32),('FsBlocks',U64),('Write',WRITE),
        ('FlushDevice',FLUSH),('IsHomeBlock',HOME),('CommitUnixSeconds',U64),('CommitNanoseconds',U32),('State',I32)]
    if research:fields+=[('LabSuperBase',PTR)]
    io=type('IO',(C.Structure,),{'_fields_':fields})
    class Row(C.Structure):_fields_=[('Home',U64),('Image',PTR)]
    for name,args in [('Ext4LabEncodeSuperTransition',[PTR,PTR]),('Ext4SetRecoveryFlag',[PTR,U8]),
        ('Ext4CommitOrdered',[PTR,PTR,PTR,U32,PTR,U32,PTR,U32]),('Ext4FinishOrderedVolume',[PTR,PTR,PTR,PTR,U32]),
        ('Ext4CheckpointRecoveredJournal',[PTR,PTR,U32,PTR,U32])]:
        fn=getattr(dll,name);fn.argtypes=args;fn.restype=I32
    dll.Ext4CheckAtomicGeometry.argtypes=[U32,U32,U32,U64,U64,U32,U8];dll.Ext4CheckAtomicGeometry.restype=I32
    if research:
        dll.Ext4LabCheckRecoveryStart.argtypes=[PTR];dll.Ext4LabCheckRecoveryStart.restype=I32
        dll.Ext4LabPrepareRecoveredSuper.argtypes=[PTR,PTR,PTR,PTR,U32]
        dll.Ext4LabPrepareRecoveredSuper.restype=I32
    return io,Row


def main():
    output=ROOT/'build/lab-ordered-check';output.mkdir(parents=True,exist_ok=True)
    lock=output/'runner.lock'
    with lock.open('x') as stream:stream.write(str(os.getpid()))
    try:
        default=compiled(output/'default',False);configure(default,False)
        assert default.Ext4CheckAtomicGeometry(512,512,0,1048576,67108864,BS,1)<0
        old=C.create_string_buffer(superblock());candidate=C.create_string_buffer(superblock())
        assert default.Ext4LabEncodeSuperTransition(old,candidate)<0
        dll=compiled(output/'research',True);IO,Row=configure(dll,True)
        baseline=C.create_string_buffer(superblock());before=baseline.raw
        dirty=C.create_string_buffer(superblock());assert dll.Ext4SetRecoveryFlag(dirty,1)==0
        naturally_dirty=dirty.raw[:1024]
        assert dll.Ext4LabCheckRecoveryStart(dirty)==0 # Eligibility only; every effective journal image still preflighted.
        assert dll.Ext4LabEncodeSuperTransition(baseline,dirty)==0
        encoded=dirty.raw[:1024]
        assert encoded[512:]==before[512:1024] and encoded!=naturally_dirty
        assert dll.Ext4LabCheckRecoveryStart(dirty)==0 # Canonical appearance is no provenance proof.
        assert dll.Ext4LabCheckRecoveryStart(baseline)==0

        def case(sb=encoded,fail_at=None):
            events=[];written={}
            def write(ctx,is_journal,block,image):
                events.append(('write',bool(is_journal),block))
                if len(events)-1==fail_at:return C.c_int32(0xc0000185).value
                written[bool(is_journal),block]=C.string_at(image,BS);return 0
            def flush(ctx):
                events.append(('flush',))
                return C.c_int32(0xc0000185).value if len(events)-1==fail_at else 0
            callbacks=(WRITE(write),FLUSH(flush),HOME(lambda ctx,block:block<16384))
            io=IO();io.BlockBytes=BS;io.JournalBlocks=1024;io.FsBlocks=16384
            io.Write,io.FlushDevice,io.IsHomeBlock=callbacks;io.CommitUnixSeconds=1796137200
            io.LabSuperBase=C.cast(baseline,PTR)
            image=C.create_string_buffer(bytes(1024)+sb+bytes(2048));j=C.create_string_buffer(journal());scratch=C.create_string_buffer(3*BS)
            row=Row(0,C.cast(image,PTR));saved=image.raw
            status=dll.Ext4CommitOrdered(C.byref(io),j,None,0,C.byref(row),1,scratch,len(scratch))
            assert image.raw==saved and baseline.raw==before
            return status,io,j,scratch,image,row,events,written,callbacks

        good=case();status,io,j,scratch,image,row,events,written,callbacks=good
        assert status==0 and io.State==0
        assert written[True,2]==written[False,0] and written[True,2][1024:2048]==encoded
        desc=bytearray(written[True,1]);stored=struct.unpack_from('>I',desc,BS-4)[0];desc[-4:]=bytes(4)
        assert crc32c(UUID+desc)==stored
        assert struct.unpack_from('>I',desc,24)[0]==crc32c(UUID+struct.pack('>I',10)+written[True,2])
        failures=0
        for at in range(len(events)):
            status,x,jx,sx,ix,rx,ex,wx,cx=case(fail_at=at)
            assert status<0 and x.State==2
            n=len(ex)
            assert dll.Ext4CommitOrdered(C.byref(x),jx,None,0,C.byref(rx),1,sx,len(sx))<0 and len(ex)==n
            failures+=1
        rejected=0
        for offset in (512,624,628,640):
            bad=bytearray(naturally_dirty);bad[offset]^=1;bad=natural(bad)
            status,x,_,_,_,_,ex,_,_=case(bad)
            assert status<0 and x.State==0 and not ex
            rejected+=1
        status,x,_,_,_,_,ex,_,_=case(naturally_dirty)
        assert status<0 and x.State==0 and not ex # Never encode after journal checksumming.
        active=C.create_string_buffer(journal(True));n=len(events)
        assert dll.Ext4CheckpointRecoveredJournal(C.byref(io),active,11,scratch,len(scratch))<0 and len(events)==n
        assert dll.Ext4FinishOrderedVolume(C.byref(io),image,j,scratch,len(scratch))==0 and io.State==3
        final=image.raw[1024:2048]
        assert not struct.unpack_from('<I',final,96)[0]&4 and final[512:]==before[512:1024]
        assert crc32c(final[:1020])==struct.unpack_from('<I',final,1020)[0]
        # A naturally checksummed Linux after-image is validated before its
        # CRC-neutral home representation is constructed. Sources are immutable.
        dirty_base=C.create_string_buffer(naturally_dirty)
        before_block=C.create_string_buffer(bytes(1024)+naturally_dirty+bytes(2048))
        candidate=bytearray(naturally_dirty);struct.pack_into('<I',candidate,12,11999)
        candidate=natural(candidate)
        original_block=C.create_string_buffer(bytes(1024)+candidate+bytes(2048))
        canonical=C.create_string_buffer(b'\xa7'*BS)
        frozen=(dirty_base.raw,before_block.raw,original_block.raw)
        assert dll.Ext4LabPrepareRecoveredSuper(dirty_base,before_block,original_block,canonical,BS)==0
        assert frozen==(dirty_base.raw,before_block.raw,original_block.raw)
        recovered=canonical.raw[1024:2048]
        assert recovered[512:]==naturally_dirty[512:]
        assert struct.unpack_from('<I',recovered,12)[0]==11999
        assert crc32c(recovered[:1020])==struct.unpack_from('<I',recovered,1020)[0]
        # A cold retry may observe either side of the atomic primary sector.
        # Rebaseline from that actual valid image; original Linux bytes stay
        # unchanged, and canonical replay must converge to identical homes.
        replay_retry_cases=0
        for observed in (before_block.raw[:BS],canonical.raw[:BS]):
            retry_before=C.create_string_buffer(observed)
            retry_base=C.create_string_buffer(observed[1024:2048])
            for free_blocks in (11999,11998):
                next_sb=bytearray(naturally_dirty);struct.pack_into('<I',next_sb,12,free_blocks)
                logged=C.create_string_buffer(bytes(1024)+natural(next_sb)+bytes(2048))
                expected=C.create_string_buffer(BS);actual=C.create_string_buffer(BS)
                assert dll.Ext4LabPrepareRecoveredSuper(dirty_base,before_block,logged,expected,BS)==0
                assert dll.Ext4LabPrepareRecoveredSuper(retry_base,retry_before,logged,actual,BS)==0
                assert expected.raw==actual.raw and logged.raw[1024:2048]==natural(next_sb)
                replay_retry_cases+=1
        replay_rejects=0
        for offset in (60,136,512,624,628,640):
            bad=bytearray(candidate);bad[offset]^=1;bad=natural(bad)
            raw=C.create_string_buffer(bytes(1024)+bad+bytes(2048))
            out=C.create_string_buffer(b'\xa7'*BS);saved=(raw.raw,out.raw)
            assert dll.Ext4LabPrepareRecoveredSuper(dirty_base,before_block,raw,out,BS)<0
            assert saved==(raw.raw,out.raw)
            replay_rejects+=1
        for offset in (0,2048,1024+1020):
            bad=bytearray(original_block.raw[:BS]);bad[offset]^=1
            raw=C.create_string_buffer(bytes(bad));out=C.create_string_buffer(b'\xa7'*BS)
            saved=(raw.raw,out.raw)
            assert dll.Ext4LabPrepareRecoveredSuper(dirty_base,before_block,raw,out,BS)<0
            assert saved==(raw.raw,out.raw)
            replay_rejects+=1
        assert dll.Ext4LabPrepareRecoveredSuper(dirty_base,before_block,original_block,original_block,BS)<0
        assert dll.Ext4LabPrepareRecoveredSuper(dirty_base,before_block,original_block,before_block,BS)<0
        assert dll.Ext4LabPrepareRecoveredSuper(dirty_base,before_block,original_block,C.byref(original_block,512),BS)<0
        assert dll.Ext4LabPrepareRecoveredSuper(dirty_base,before_block,original_block,dirty_base,BS)<0
        assert dll.Ext4LabPrepareRecoveredSuper(baseline,before_block,original_block,canonical,BS)<0
        guard_events=[]
        guard_callbacks=(WRITE(lambda *args:guard_events.append('write') or 0),
                         FLUSH(lambda *args:guard_events.append('flush') or 0),HOME(lambda *args:1))
        broken_base=bytearray(naturally_dirty);broken_base[1020]^=1
        orphan_base=bytearray(naturally_dirty);struct.pack_into('<I',orphan_base,232,5)
        retire_guard_cases=0
        for raw_base,bs in ((before[:1024],BS),(bytes(broken_base),BS),(natural(orphan_base),BS),(naturally_dirty,2048)):
            rb=C.create_string_buffer(raw_base);guard=IO();guard.BlockBytes=bs;guard.JournalBlocks=1024
            guard.FsBlocks=16384;guard.Write,guard.FlushDevice,guard.IsHomeBlock=guard_callbacks
            guard.LabSuperBase=C.cast(rb,PTR)
            active=C.create_string_buffer(journal(True));gs=C.create_string_buffer(BS)
            assert dll.Ext4CheckpointRecoveredJournal(C.byref(guard),active,11,gs,BS)<0
            assert guard.State==0 and not guard_events
            retire_guard_cases+=1
        # Retire and finish only with the explicit dirty recovery baseline.
        # Inject each logical write/barrier; uncertainty must fence the session.
        def finish_recovery(fail_at=None):
            events=[]
            def write(ctx,is_journal,block,image):
                events.append(('write',bool(is_journal),block))
                return C.c_int32(0xc0000185).value if len(events)-1==fail_at else 0
            def flush(ctx):
                events.append(('flush',))
                return C.c_int32(0xc0000185).value if len(events)-1==fail_at else 0
            callbacks=(WRITE(write),FLUSH(flush),HOME(lambda ctx,block:block<16384))
            rio=IO();rio.BlockBytes=BS;rio.JournalBlocks=1024;rio.FsBlocks=16384
            rio.Write,rio.FlushDevice,rio.IsHomeBlock=callbacks;rio.LabSuperBase=C.cast(dirty_base,PTR)
            active=C.create_string_buffer(journal(True));scratch=C.create_string_buffer(BS)
            home=C.create_string_buffer(canonical.raw[:BS])
            result=dll.Ext4CheckpointRecoveredJournal(C.byref(rio),active,11,scratch,BS)
            if result==0:result=dll.Ext4FinishOrderedVolume(C.byref(rio),home,active,scratch,BS)
            return result,rio,events,home,callbacks
        result,rio,recovery_events,home,callbacks=finish_recovery()
        assert result==0 and rio.State==3
        assert home.raw[1024+512:2048]==naturally_dirty[512:]
        assert not struct.unpack_from('<I',home.raw,1024+96)[0]&4
        for at in range(len(recovery_events)):
            result,rio,events,_,callbacks=finish_recovery(at)
            assert result<0 and rio.State==2
        result={'default_checked_512n_refused':True,'default_encoder_disabled':True,
            'canonical_payload_equals_checkpoint':True,'native_jbd2_descriptor_and_payload_checksums_valid':True,
            'failed_io_boundaries_fenced_without_retry':failures,'real_second_half_change_cases_refused_before_io':rejected,
            'noncanonical_naturally_valid_payload_refused_before_io':True,'bound_dirty_start_requires_replay_preflight':True,
            'recovered_journal_retirement_refused_in_clean_writer_mode':True,'clean_finish_keeps_second512_and_crc':True,
            'natural_replay_payload_validated_then_encoded_without_input_mutation':True,
            'cold_rebaseline_before_or_after_primary_write_converges':replay_retry_cases,
            'unsupported_replay_primary_cases_refused_without_output_mutation':replay_rejects,
            'recovery_retirement_and_clean_finish_failure_boundaries_fenced':len(recovery_events),
            'overlapping_replay_buffers_and_clean_recovery_baseline_refused':True,
            'invalid_retirement_baseline_or_geometry_refused_before_io':retire_guard_cases,
            'kernel_integration_translation_units_compiled_both_modes':['volume_tx.c','recover.c','atomic_io.c'],
            'physical_devices_or_vm_used':False,'disk_images_created':False}
        (output/'report.json').write_text(json.dumps(result,indent=2)+'\n');print(json.dumps(result))
    finally:lock.unlink()


if __name__=='__main__':main()
