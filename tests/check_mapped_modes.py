"""Bounded mode-precedence checks against the production shared policy helper."""
import ctypes as C
import json
from pathlib import Path
import stat

ROOT=Path(__file__).resolve().parents[1]
OUT=ROOT/'build/permission-fallback-check'

def check():
    from build_open_cache_host import build_host
    dll=C.CDLL(str(build_host(OUT)))
    call=dll.TestMode
    call.restype=C.c_ubyte
    call.argtypes=[C.c_uint32,C.c_uint32,C.c_uint32,C.c_uint32,C.c_ushort,C.c_ubyte,C.c_uint32]
    no_id=0xffffffff
    examples=[
        ('owner-does-not-fall-through',1000,100,1000,2000,0o077,4,False),
        ('owner-allows-without-group-or-other',1000,100,1000,2000,0o700,7,True),
        ('primary-group-denial-wins-over-other',1000,100,3000,100,0o007,4,False),
        ('primary-group-allows-without-other',1000,100,3000,100,0o070,7,True),
        ('unknown-supplementary-read-denial',1000,100,3000,2000,0o004,4,False),
        ('unknown-supplementary-write-denial',1000,100,3000,2000,0o002,2,False),
        ('unknown-supplementary-search-denial',1000,100,3000,2000,0o001,1,False),
        ('both-classes-read',1000,100,3000,2000,0o044,4,True),
        ('both-classes-read-write',1000,100,3000,2000,0o066,6,True),
        ('both-classes-read-search',1000,100,3000,2000,0o055,5,True),
        ('disjoint-class-bits-cannot-combine',1000,100,3000,2000,0o042,6,False),
        ('unmapped-still-other-only',no_id,no_id,3000,2000,0o004,4,True),
        ('unmapped-cannot-use-group',no_id,2000,3000,2000,0o040,4,False),
    ]
    results=[]
    for kind in (stat.S_IFREG,stat.S_IFDIR):
        for label,uid,gid,owner,group,mode,request,expected in examples:
            observed=bool(call(uid,gid,owner,group,kind|mode,0,request))
            if observed!=expected: raise ValueError(f'{label}: got {observed}, expected {expected}')
            results.append(dict(case=label,directory=kind==stat.S_IFDIR,expected=expected))
    combinations=0
    for mode in range(0o1000):
        for request in range(8):
            for uid,gid,owner,group,bits in (
                (1000,100,1000,2000,mode>>6),
                (1000,100,3000,100,mode>>3),
                (1000,100,3000,2000,mode&(mode>>3)),
                (no_id,no_id,3000,2000,mode)):
                expected=bits&request==request
                if bool(call(uid,gid,owner,group,stat.S_IFREG|mode,0,request))!=expected:
                    raise ValueError('Mode precedence combination failed')
                combinations+=1
    for request in (1,2,3,4,5,6,7):
        if call(1000,100,1000,100,stat.S_IFREG|0o777,1,request):
            raise ValueError('Access ACL unexpectedly fell back to mode bits')
    report=dict(passed=True,explicit_cases=results,mode_request_identity_combinations=combinations,
        scope='Actual Ext2ReaderAllowed via memory-only host adapter; root role bypass audited at call sites, not modeled as UID0',
        images_or_devices_used=False)
    (OUT/'results.json').write_text(json.dumps(report,indent=2))
    print(f'Mapped mode fallback: {len(results)} explicit cases + {combinations} combinations passed.')

if __name__=='__main__':check()
