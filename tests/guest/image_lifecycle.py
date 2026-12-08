"""Cleanup policy for fresh, terminal image runs; captures may have a handoff.

No VM is stopped here. Unknown/live guests retain all images. Inputs and shared
base disks must never appear in owned_names. Only exact names are disposed.
"""
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import stat
import sys

from lab_artifacts import dispose_run_images, run_guest_stopped, validate_run_directory

REGISTERED_HANDOFF_ROOTS = {'qemu_indexed_unlink':
    Path(__file__).resolve().parents[2]/'build/vm/standalone/indexed-runs',
    'qemu_lab512n_replay': Path(__file__).resolve().parents[2]/'build/vm/standalone/lab512n-replay-runs'}


@contextmanager
def _marker(root, name, value):
    path = root/name
    with path.open('x') as stream:
        stream.write(value)
    failure = None
    try:
        yield
    except BaseException as error:
        failure = error
        raise
    finally:
        try:
            validate_run_directory(root)
            if path.read_text() != value:
                raise ValueError(f'Cleanup ownership marker changed: {name}')
            path.unlink()
        except BaseException as cleanup_error:
            if failure is None:
                raise
            failure.add_note(f'Ownership marker cleanup also failed: {cleanup_error}')


def _namespaced_pid():
    return json.dumps(dict(pid=os.getpid(), pid_namespace='windows' if os.name == 'nt' else 'linux'))


class ImageRun:
    def __init__(self):
        self.started = False
        self.fingerprints = {}

    def guest_launch(self):
        # Set before calling the guest launcher. A launch without a recorded
        # PID is uncertain and must retain its images, including on failure.
        self.started = True


@contextmanager
def fresh_image_run(directory, owned_names, *, producer, handoff=(), keep_images=False):
    directory = Path(directory)
    directory.mkdir(parents=True, exist_ok=False)
    root = validate_run_directory(directory)
    owned_names, handoff = tuple(owned_names), tuple(handoff)
    if not set(handoff).issubset(owned_names):
        raise ValueError('Handoff images must be owned outputs')
    dispose_run_images(root, owned_names, keep_images=True)  # Validate names before work.
    lock_name = 'runner.lock' if os.name == 'nt' else 'runner-linux.lock'
    lock_value = str(os.getpid()) if os.name == 'nt' else _namespaced_pid()
    with _marker(root, lock_name, lock_value):
        state, failure = ImageRun(), None
        try:
            yield state
        except BaseException as error:
            failure = error
            raise
        finally:
            try:
                stopped = run_guest_stopped(root, never_started=not state.started)
                if not stopped:
                    report = dict(policy='retain-live-or-unknown-guest', guest_stopped=False,
                                  keep_images=keep_images, owned_names=list(owned_names))
                else:
                    before = dispose_run_images(root, owned_names, keep_images=True)
                    retained = set(handoff) if failure is None else set()
                    report = dispose_run_images(root, owned_names if keep_images else
                        [name for name in owned_names if name not in retained], keep_images=keep_images)
                    after = dispose_run_images(root, owned_names, keep_images=True)
                    for field in ('remaining', 'remaining_count', 'remaining_bytes'):
                        report[field] = after[field]
                    if retained and not keep_images:
                        report['policy'] = 'handoff'
                    report.update(guest_stopped=True, handoff=[item for item in before['remaining']
                        if item['name'] in retained], keep_images=keep_images)
                    if retained:
                        receipt = dict(schema=1, producer=producer, guest_stopped=True,
                            keep_images=keep_images, images=[dict(item, **state.fingerprints.get(item['name'], {}))
                                for item in before['remaining'] if item['name'] in retained])
                        (root/'image-handoff.json').write_text(json.dumps(receipt, indent=2))
                report.update(producer=producer, outcome='failed' if failure else 'passed')
                if failure:
                    report['failure'] = f'{type(failure).__name__}: {failure}'
                validate_run_directory(root)
                (root/'image-cleanup.json').write_text(json.dumps(report, indent=2))
            except BaseException as cleanup_error:
                if failure is None:
                    raise
                failure.add_note(f'Image cleanup also failed: {cleanup_error}')
                print(f'Image cleanup also failed: {cleanup_error}', file=sys.stderr)


@contextmanager
def consume_image_handoff(source, producer, *, keep_images=False):
    """Consume one terminal capture only with its producer's content receipt.

    The producer has positively observed guest exit and cannot resume a fresh
    run directory. The consumer receives image bytes from one read, reused for
    its fingerprint. Ordinary inputs without that receipt are never deleted.
    """
    source = Path(source).absolute()
    registered = REGISTERED_HANDOFF_ROOTS.get(producer)
    if registered is None or source.parent.parent != registered:
        yield source.read_bytes()
        return
    receipt_path = source.parent/'image-handoff.json'
    try:
        info = receipt_path.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or getattr(info, 'st_file_attributes', 0) & 0x400:
            raise ValueError('Handoff receipt must be a plain, unlinked file')
        receipt = json.loads(receipt_path.read_text())
    except FileNotFoundError:
        yield source.read_bytes()
        return
    if receipt.get('producer') != producer:
        yield source.read_bytes()
        return
    root = validate_run_directory(source.parent)
    if (root/'runner.lock').exists() or (root/'runner-linux.lock').exists():
        raise ValueError('Producer ownership is still active or unresolved; retaining input')
    with _marker(root, 'image-consumer.lock', _namespaced_pid()):
        dispose_run_images(root, (source.name,), keep_images=True)
        def identity():
            current = source.lstat()
            return current.st_dev, current.st_ino, current.st_size, current.st_mtime_ns
        original = identity()
        data = source.read_bytes()
        if identity() != original:
            raise ValueError('Capture changed while reading; retaining input')
        rows = receipt.get('images', [])
        if (receipt.get('schema') != 1 or receipt.get('guest_stopped') is not True or len(rows) != 1 or
            rows[0].get('name') != source.name or rows[0].get('bytes') != len(data) or
            rows[0].get('sha256') != hashlib.sha256(data).hexdigest()):
            raise ValueError('Capture does not match its terminal producer handoff; retaining input')
        failure = None
        try:
            yield data
        except BaseException as error:
            failure = error
            raise
        finally:
            try:
                if identity() != original:
                    raise ValueError('Capture changed during verification; retaining input')
                report = dispose_run_images(root, (source.name,),
                    keep_images=keep_images or receipt.get('keep_images') is True)
                report.update(producer=producer, handoff_consumed=True,
                              outcome='failed' if failure else 'passed')
                if failure:
                    report['failure'] = f'{type(failure).__name__}: {failure}'
                (root/'image-consumption.json').write_text(json.dumps(report, indent=2))
            except BaseException as cleanup_error:
                if failure is None:
                    raise
                failure.add_note(f'Handoff cleanup also failed: {cleanup_error}')
                print(f'Handoff cleanup also failed: {cleanup_error}', file=sys.stderr)
