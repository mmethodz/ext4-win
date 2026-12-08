"""Tiny generated-file ownership checks; no images, VM, or physical storage."""
import hashlib
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/'tests/guest'))
import qemu_indexed_create as runner

class IndexedCreateLifecycle(unittest.TestCase):
    def setUp(self):
        parent = ROOT/'build/indexed-create-check'; parent.mkdir(parents=True,exist_ok=True)
        self.temporary = tempfile.TemporaryDirectory(dir=parent)
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.source = self.root/'indexed-create.vhd'
        self.source.write_bytes(b'plain generated test bytes, not a disk image')
        manifest = dict(producer='indexed_create.prepare_guest',consumer='qemu_indexed_create',
            fixture=self.source.name,fixture_sha256=hashlib.sha256(self.source.read_bytes()).hexdigest(),
            default_acl=dict(inline=True,access_acl_absent=True,external_xattr_block=0,inline_xattr_indexes=[3]))
        (self.root/'guest-fixture.json').write_text(json.dumps(manifest))

    def result(self,stopped):
        def fake(output,source,package,expected,manifest_path,manifest,accepted):
            output.mkdir(parents=True)
            token = 'this mock consumer'
            (source.parent/'guest-consumer.lock').write_text(token); accepted[0] = token
            (output/'image-cleanup.json').write_text(json.dumps(dict(guest_stopped=stopped)))
        return fake

    def test_only_confirmed_stopped_consumer_deletes_its_generated_source(self):
        with patch.object(runner.lab,'LAB',self.root/'lab'),patch.object(runner,'_run',self.result(True)):
            runner.run('owned',self.source,self.root)
        self.assertFalse(self.source.exists())
        self.assertFalse((self.root/'guest-consumer.lock').exists())
        self.assertEqual(json.loads((self.root/'source-consumed.json').read_text())['deleted_count'],1)

    def test_unknown_guest_retains_source_and_ownership_lock(self):
        with patch.object(runner.lab,'LAB',self.root/'lab'),patch.object(runner,'_run',self.result(False)):
            runner.run('unknown',self.source,self.root)
        self.assertTrue(self.source.exists())
        self.assertTrue((self.root/'guest-consumer.lock').exists())

    def test_rejected_existing_run_never_claims_or_deletes_input(self):
        with patch.object(runner.lab,'LAB',self.root/'lab'),patch.object(runner,'_run',side_effect=FileExistsError):
            with self.assertRaises(FileExistsError): runner.run('retained',self.source,self.root)
        self.assertTrue(self.source.exists())
        self.assertFalse((self.root/'guest-consumer.lock').exists())

    def test_unrecognized_source_receipt_is_not_consumed(self):
        (self.root/'guest-fixture.json').write_text('{}')
        with self.assertRaises(ValueError): runner.run('wrong',self.source,self.root)
        self.assertTrue(self.source.exists())

    def test_source_without_verified_default_only_acl_is_not_claimed(self):
        path = self.root/'guest-fixture.json'
        manifest = json.loads(path.read_text()); manifest['default_acl']['access_acl_absent'] = False
        path.write_text(json.dumps(manifest))
        with patch.object(runner,'_run') as work:
            with self.assertRaises(ValueError): runner.run('wrongacl',self.source,self.root)
            work.assert_not_called()
        self.assertTrue(self.source.exists())

    def test_acl_ack_requires_both_failures_and_exact_phase(self):
        value = dict(phase='Initial',read=True,enumeration=True,file_create_error=50,mkdir_error=50)
        def line(): return 'DEFAULT_ACL_NATIVE_REFUSAL_ACK '+json.dumps(value)
        self.assertEqual(runner.default_acl_ack(line(),'Initial'),value)
        for update in (dict(phase='AfterRestart'),dict(file_create_error=5),dict(mkdir_error=0),dict(read=False)):
            invalid = dict(value,**update)
            with self.assertRaises(ValueError): runner.default_acl_ack('DEFAULT_ACL_NATIVE_REFUSAL_ACK '+json.dumps(invalid),'Initial')
        for text in ('',line()+'\n'+line()):
            with self.assertRaises(ValueError): runner.default_acl_ack(text,'Initial')

if __name__ == '__main__': unittest.main()
