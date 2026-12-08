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
            fixture=self.source.name,fixture_sha256=hashlib.sha256(self.source.read_bytes()).hexdigest())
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

if __name__ == '__main__': unittest.main()
