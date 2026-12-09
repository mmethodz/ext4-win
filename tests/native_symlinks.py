"""Mounted Win32/PowerShell/cmd symlink regression in the disposable guest."""
import argparse
import base64
import ctypes as C
import hashlib
import json
import mmap
import os
from pathlib import Path
import struct
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))

from native_lab_replay import token_proof

APPEND = b'Windows wrote through canonical symlink target\n'
P, U32 = C.c_void_p, C.c_uint32
K = None
INVALID = C.c_void_p(-1).value
DIR, REPARSE, TAG = 0x10, 0x400, 0xa000000c


class FindData(C.Structure):
    _fields_ = [
        ('attrs', U32),
        ('times', U32 * 6),
        ('size_hi', U32),
        ('size_lo', U32),
        ('tag', U32),
        ('reserved', U32),
        ('name', C.c_wchar * 260),
        ('alternate', C.c_wchar * 14),
    ]


class HandleInfo(C.Structure):
    _fields_ = [
        ('attrs', U32),
        ('times', U32 * 6),
        ('serial', U32),
        ('size_hi', U32),
        ('size_lo', U32),
        ('links', U32),
        ('id_hi', U32),
        ('id_lo', U32),
    ]


class AttributeTag(C.Structure):
    _fields_ = [('attrs', U32), ('tag', U32)]


class AttributeData(C.Structure):
    _fields_ = [
        ('attrs', U32),
        ('times', U32 * 6),
        ('size_hi', U32),
        ('size_lo', U32),
    ]


class StandardInfo(C.Structure):
    _fields_ = [
        ('allocation', C.c_int64),
        ('size', C.c_int64),
        ('links', U32),
        ('delete_pending', C.c_ubyte),
        ('directory', C.c_ubyte),
    ]


def configure():
    global K
    K = C.WinDLL('kernel32', use_last_error=True)
    for name, args, result in (
        ('CreateFileW', [C.c_wchar_p, U32, U32, P, U32, U32, P], P),
        ('CloseHandle', [P], C.c_int),
        ('FindFirstFileW', [C.c_wchar_p, P], P),
        ('FindNextFileW', [P, P], C.c_int),
        ('FindClose', [P], C.c_int),
        ('GetFileAttributesW', [C.c_wchar_p], U32),
        ('GetFileInformationByHandle', [P, P], C.c_int),
        ('GetFileAttributesExW', [C.c_wchar_p, U32, P], C.c_int),
        ('QueryDosDeviceW', [C.c_wchar_p, C.c_wchar_p, U32], U32),
        ('GetFileInformationByHandleEx', [P, U32, P, U32], C.c_int),
        ('ReadFile', [P, P, U32, P, P], C.c_int),
        ('CreateFileMappingW', [P, P, U32, U32, U32, C.c_wchar_p], P),
        ('DeviceIoControl', [P, U32, P, U32, P, U32, P, P], C.c_int),
    ):
        method = getattr(K, name)
        method.argtypes = args
        method.restype = result


def opened(path, *, raw=False, access=0x80, disposition=3):
    handle = K.CreateFileW(
        str(path), access, 7, None, disposition,
        0x02000000 | (0x00200000 if raw else 0), None,
    )
    if handle == INVALID:
        error = C.WinError(C.get_last_error())
        error.filename = str(path)
        raise error
    return handle


def metadata(path, raw=False):
    handle = opened(path, raw=raw)
    try:
        info, tag, standard = HandleInfo(), AttributeTag(), StandardInfo()
        if not K.GetFileInformationByHandle(handle, C.byref(info)):
            raise C.WinError(C.get_last_error())
        if not K.GetFileInformationByHandleEx(handle, 9, C.byref(tag), C.sizeof(tag)):
            raise C.WinError(C.get_last_error())
        if not K.GetFileInformationByHandleEx(
            handle, 1, C.byref(standard), C.sizeof(standard),
        ):
            raise C.WinError(C.get_last_error())
        return dict(
            attrs=tag.attrs,
            tag=tag.tag,
            id=(info.id_hi << 32) | info.id_lo,
            serial=info.serial,
            standard_directory=bool(standard.directory),
            standard_size=standard.size,
        )
    finally:
        K.CloseHandle(handle)


def listing(path):
    data = FindData()
    handle = K.FindFirstFileW(str(path / '*'), C.byref(data))
    if handle == INVALID:
        raise C.WinError(C.get_last_error())
    result = {}
    try:
        while True:
            if data.name not in ('.', '..'):
                result[data.name] = dict(
                    attrs=data.attrs, tag=data.tag,
                    size=(data.size_hi << 32) | data.size_lo,
                )
            if not K.FindNextFileW(handle, C.byref(data)):
                if C.get_last_error() != 18:
                    raise C.WinError(C.get_last_error())
                break
    finally:
        K.FindClose(handle)
    return result


def path_attributes(path):
    attrs = K.GetFileAttributesW(str(path))
    if attrs == 0xffffffff:
        raise C.WinError(C.get_last_error())
    extended = AttributeData()
    if not K.GetFileAttributesExW(str(path), 0, C.byref(extended)):
        raise C.WinError(C.get_last_error())
    return dict(
        get_attributes=attrs, get_attributes_ex=extended.attrs,
        size=(extended.size_hi << 32) | extended.size_lo,
    )


def control(handle, code, source=None, size=4096):
    incoming = C.create_string_buffer(source) if source is not None else None
    output = C.create_string_buffer(size) if size else None
    if output is not None:
        C.memset(output, 0xa5, size)
    used = U32(0)
    success = K.DeviceIoControl(
        handle, code, incoming, len(source) if source is not None else 0,
        output, size, C.byref(used), None,
    )
    error = 0 if success else C.get_last_error()
    if not success and output is not None:
        assert output.raw == bytes([0xa5]) * size, dict(
            control=hex(code), size=size, error=error,
            returned=used.value, output_changed=True,
        )
    return (
        bool(success), error, used.value,
        output.raw[:used.value] if output is not None and success else b'',
    )


def readlink(path, target, rw):
    handle = opened(path, raw=True)
    try:
        success, error, used, data = control(handle, 0x900a8)
        if not success:
            raise AssertionError(dict(
                path=str(path), control='GET_REPARSE_POINT',
                error=error, returned=used,
            ))
        tag, length, _, sub_at, sub_len, print_at, print_len, flags = (
            struct.unpack_from('<IHHHHHHI', data)
        )
        assert tag == TAG and used == length + 8 and len(data) == used
        substitute = data[20 + sub_at:20 + sub_at + sub_len].decode('utf-16-le')
        printed = data[20 + print_at:20 + print_at + print_len].decode('utf-16-le')
        assert printed == target.replace('/', '\\'), (str(path), printed, target)
        if target.startswith('/'):
            assert (
                flags == 0
                and substitute.startswith('\\??\\')
                and substitute.endswith(target.replace('/', '\\'))
            )
            plain = substitute[4:]
            suffix = target.replace('/', '\\')
            namespace = plain[:-len(suffix)]
            assert plain[len(namespace):] == suffix, substitute
            if namespace.startswith('GLOBALROOT\\Device\\'):
                components = namespace[len('GLOBALROOT\\Device\\'):].split('\\')
                assert components and all(
                    component and component not in ('.', '..')
                    and not any(c in component for c in ':/?')
                    for component in components
                ), namespace
                volume_root = '\\\\?\\' + namespace + '\\'
            elif len(namespace) == 2 and namespace[1] == ':':
                volume_root = namespace + '\\'
            else:
                assert (
                    namespace.startswith('Volume{') and namespace.endswith('}')
                ), namespace
                volume_root = '\\\\?\\' + namespace + '\\'
            # Keep the trailing slash: pathlib strips it from GLOBALROOT paths,
            # turning a root-directory open into a volume-device open.
            actual_root = metadata(volume_root)
            expected_root = metadata(Path(path.anchor))
            assert (
                (actual_root['id'], actual_root['serial'])
                == (expected_root['id'], expected_root['serial'])
            ), substitute
        else:
            assert flags == 1 and substitute == printed
        for size in (0, 1, 7, 8, 19, used - 1):
            ok, code, count, _ = control(handle, 0x900a8, size=size)
            assert (
                not ok
                and code in ((87, 122) if size == 0 else (122,))
                and count == 0
            ), (str(path), size, code, count)
        ok, code, count, exact = control(handle, 0x900a8, size=used)
        assert ok and count == used and exact == data
        mutation = []
        for code, request in (
            (0x900a4, data), (0x900ac, struct.pack('<IHH', TAG, 0, 0)),
        ):
            ok, error, count, _ = control(handle, code, request)
            assert not ok and error == 5 and count == 0, (
                str(path), hex(code), error, count,
            )
            mutation.append(error)
        return dict(
            print_name=printed, substitute_name=substitute,
            flags=flags, bytes=used, mutation_errors=mutation,
        )
    finally:
        K.CloseHandle(handle)


def denied(call, allowed):
    try:
        call()
    except OSError as error:
        assert error.winerror in allowed, (error.winerror, allowed)
        return error.winerror
    raise AssertionError('Expected operation to fail')


def open_read(path):
    handle = opened(path, access=0x80000000)
    K.CloseHandle(handle)


def commands(root):
    script = f'''$ErrorActionPreference='Stop'; $p=Get-Item -LiteralPath '{root}bin';
$items=@(Get-ChildItem -LiteralPath '{root}bin' | ForEach-Object Name);
Set-Location -LiteralPath '{root}bin'; $body=Get-Content -LiteralPath '.\\tool.txt' -Raw;
$raw=[Convert]::ToBase64String([IO.File]::ReadAllBytes('{root}bin\\tool.txt'));
[pscustomobject]@{{container=$p.PSIsContainer;attributes=[int]$p.Attributes;names=$items;body=$body.ToString();raw_base64=$raw;location=(Get-Location).Path}} | ConvertTo-Json -Compress'''
    result = subprocess.run(
        ['powershell.exe', '-NoProfile', '-NonInteractive', '-Command', script],
        capture_output=True, text=True, timeout=45,
    )
    assert result.returncode == 0, (result.stdout, result.stderr)
    data = json.loads(result.stdout)
    assert data['container'] and 'tool.txt' in data['names']
    assert data['body'] == 'native ext4 merged usr bin\n', (repr(data['body']), data)
    assert base64.b64decode(data['raw_base64']) == b'native ext4 merged usr bin\n', data
    # cmd.exe parses its command tail itself; passing a sequence would apply
    # CRT backslash-quote escaping that cmd does not understand for these paths.
    command = (
        f'"{os.environ["ComSpec"]}" /d /s /c "dir /b "{root}bin"'
        f' && cd /d "{root}bin" && type tool.txt"'
    )
    result = subprocess.run(command, capture_output=True, text=True, timeout=30)
    assert (
        result.returncode == 0
        and 'tool.txt' in result.stdout
        and 'native ext4 merged usr bin' in result.stdout
    ), (result.returncode, result.stdout, result.stderr)
    return dict(powershell=data, cmd_stdout=result.stdout)


def raw_stream_refusal(path):
    handle = opened(path, raw=True, access=0x80000000)
    try:
        good, error, count, before = control(handle, 0x900a8)
        assert good and count > 20, error
        data = C.create_string_buffer(32)
        used = U32()
        ok = K.ReadFile(handle, data, 32, C.byref(used), None)
        read_error = C.get_last_error()
        assert not ok and read_error in (1, 5, 50, 87), (ok, read_error, used.value)
        mapping = K.CreateFileMappingW(handle, None, 2, 0, 0, None)
        map_error = C.get_last_error()
        if mapping:
            K.CloseHandle(mapping)
        assert not mapping and map_error in (1, 5, 50, 87, 193, 1006), map_error
        good, error, count, after = control(handle, 0x900a8)
        assert good and after == before
        return dict(
            read_error=read_error, mapping_error=map_error,
            get_reparse_still_succeeds=True,
        )
    finally:
        K.CloseHandle(handle)


def run(root, manifest, role, phase, rw=False):
    token = token_proof()
    model = json.loads(manifest.read_text())
    report = dict(role=role, phase=phase, token=token)
    errors = []

    def probe(name, action):
        try:
            return True, action()
        except Exception as error:
            row = dict(
                probe=name, error=repr(error),
                winerror=getattr(error, 'winerror', None),
            )
            errors.append(row)
            print('SYMLINK_PROBE_FAILURE ' + json.dumps(row), flush=True)
            return False, None

    try:
        report['commands'] = commands(str(root))
        print(
            'NAVIGATION_SMOKE ' + json.dumps(dict(
                result='passed', role=role, phase=phase,
                commands=report['commands'],
            )),
            flush=True,
        )
    except Exception as error:
        print(
            'NAVIGATION_SMOKE ' + json.dumps(dict(
                result='failed', role=role, phase=phase, error=repr(error),
            )),
            flush=True,
        )
        errors.append(dict(probe='navigation_smoke', error=repr(error)))
    owner = model['files']['private/owner.txt'].encode() + (
        APPEND if rw and phase == 'cold' else b''
    )

    def core_navigation():
        reference = Path('C:/Ext4Lab/ntfs-dirlink')
        report['ntfs_reference'] = dict(
            raw=metadata(reference, raw=True), followed=metadata(reference),
            path=path_attributes(reference),
        )
        report['path_attributes'] = {
            name: path_attributes(root / name)
            for name in ('bin', 'lib', 'abs-bin', 'file-link')
        }
        for name, row in report['path_attributes'].items():
            wanted = REPARSE | (0 if name == 'file-link' else DIR)
            assert row['get_attributes'] & (DIR | REPARSE) == wanted, (
                role, name, row, report['ntfs_reference'],
            )
            assert row['get_attributes_ex'] & (DIR | REPARSE) == wanted, (
                role, name, row, report['ntfs_reference'],
            )
        observed = []
        # These loops intentionally repeat metadata, enumeration and data opens to
        # exercise both cold path resolution and already-populated native caches.
        for repeat in range(3):
            for alias, target in model['read_paths'].items():
                private = target == 'private/owner.txt'
                if role == 'unmapped' and private:
                    denied(lambda p=root / alias: open_read(p), {5})
                    continue
                expected = owner if private else model['files'][target].encode()
                assert (root / alias).read_bytes() == expected, alias
                followed = metadata(root / alias)
                direct = metadata(root / target)
                assert (
                    (followed['id'], followed['serial'])
                    == (direct['id'], direct['serial'])
                )
                assert not followed['attrs'] & REPARSE and followed['tag'] == 0
            enum = listing(root)
            for name, row in model['links'].items():
                if '/' in name:
                    continue
                assert enum[name]['attrs'] & REPARSE and enum[name]['tag'] == TAG, (
                    name, enum[name],
                )
                directory = name in model['directory_links'] and not (
                    role == 'unmapped' and name == 'private-link'
                )
                assert bool(enum[name]['attrs'] & DIR) == directory, (
                    role, name, enum[name],
                )
                raw = metadata(root / name, raw=True)
                assert raw['attrs'] & REPARSE and raw['tag'] == TAG
                assert bool(raw['attrs'] & DIR) == directory, (role, name, raw)
                assert raw['standard_directory'] == directory, (role, name, raw)
                if repeat == 0:
                    observed.append(dict(path=name, enumerated=enum[name], raw=raw))
            for name in model['denied_paths']:
                denied(lambda p=root / name: open_read(p), {5})
            for name in model['missing_paths']:
                denied(lambda p=root / name: open_read(p), {2, 3, 1142, 1921})
        report['links'] = observed
        return True

    core_ok = probe("core_navigation", core_navigation)[0]
    report['reparse'] = {}
    for name, row in model['links'].items():
        ok, value = probe(
            'GET_REPARSE_POINT ' + name,
            lambda p=root / name, t=row['target']: readlink(p, t, rw),
        )
        if ok:
            report['reparse'][name] = value
    ok, value = probe(
        'raw_ReadFile_CreateFileMapping_GET file-link',
        lambda: raw_stream_refusal(root / 'file-link'),
    )
    if ok:
        report['raw_stream_refusal'] = value

    def ordinary_map():
        with (root / 'file-link').open('rb') as stream:
            with mmap.mmap(stream.fileno(), 0, access=mmap.ACCESS_READ) as view:
                assert view[:] == model['files']['usr/bin/tool.txt'].encode()
        return dict(result='pass')

    ok, value = probe('ordinary_readonly_mapping file-link', ordinary_map)
    if ok:
        report['ordinary_mapping'] = value
    if rw and role == 'mapped':
        def prerequisites():
            assert core_ok, (
                'Core identity/data checks must pass before any destructive/write probe'
            )
            target = metadata(root / 'private/owner.txt')
            alias = metadata(root / 'write-link')
            raw = metadata(root / 'write-link', raw=True)
            assert (
                (target['id'], target['serial']) == (alias['id'], alias['serial'])
            )
            assert (
                raw['id'] != target['id'] and raw['tag'] == TAG
                and raw['attrs'] & REPARSE
            )
            assert (root / 'private/owner.txt').read_bytes() == owner
            return raw

        safe, before = probe('write_identity_prerequisites write-link', prerequisites)
        if safe:
            def nofollow_mutations():
                observed = []
                for access, disposition in (
                    (0x40000000, 3), (0x10000, 3), (0x40000000, 5),
                ):
                    def nofollow():
                        handle = opened(
                            root / 'write-link', raw=True,
                            access=access, disposition=disposition,
                        )
                        K.CloseHandle(handle)

                    observed.append(denied(nofollow, {5, 50}))
                observed.append(denied(lambda: os.remove(root / 'write-link'), {5, 50}))
                observed.append(denied(
                    lambda: os.rename(root / 'write-link', root / 'renamed-link'),
                    {5, 50},
                ))
                assert metadata(root / 'write-link', raw=True) == before
                return observed

            ok, value = probe('nofollow_mutation_refusal write-link', nofollow_mutations)
            if ok:
                report['nofollow_mutation_errors'] = value

            def write_target():
                prerequisites()  # Revalidate even after an unexpected negative-probe result.
                expected = owner
                if phase == 'initial':
                    with (root / 'write-link').open('ab') as stream:
                        stream.write(APPEND)
                        stream.flush()
                        os.fsync(stream.fileno())
                    expected += APPEND
                for path in (
                    'private/owner.txt', 'write-link', 'absolute-file',
                    'private-link/owner.txt', 'lib/pkg/owner-up',
                ):
                    assert (root / path).read_bytes() == expected, path
                return hashlib.sha256(expected).hexdigest()

            ok, value = probe('ordinary_write_through write-link', write_target)
            if ok:
                report['write_through_sha256'] = value
    report['errors'] = errors
    report['result'] = 'failed' if errors else 'passed'
    print(json.dumps(report), flush=True)
    if errors:
        raise SystemExit(1)


def observe(root):
    result = dict(result='observed', token=token_proof(), paths={})
    for path in (
        'bin', 'bin/tool.txt', 'lib', 'lib/pkg/library.txt', 'private-link/owner.txt',
    ):
        row = {}
        for kind, action in (
            ('normal', lambda: metadata(root / path)),
            ('raw', lambda: metadata(root / path, True)),
        ):
            try:
                row[kind] = action()
            except OSError as error:
                row[kind] = dict(winerror=error.winerror)
        try:
            row['path_attributes'] = path_attributes(root / path)
        except OSError as error:
            row['path_attributes'] = dict(winerror=error.winerror)
        try:
            row['data'] = (root / path).read_bytes().decode()
        except OSError as error:
            row['read_error'] = error.winerror
        result['paths'][path] = row
    print(json.dumps(result), flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('root', type=Path)
    parser.add_argument('manifest', type=Path)
    parser.add_argument('--role', choices=('mapped', 'unmapped'), required=True)
    parser.add_argument('--phase', choices=('initial', 'cold'), required=True)
    parser.add_argument('--read-write', action='store_true')
    parser.add_argument('--observe', action='store_true')
    args = parser.parse_args()
    configure()
    if args.observe:
        observe(args.root)
    else:
        run(args.root, args.manifest, args.role, args.phase, args.read_write)
