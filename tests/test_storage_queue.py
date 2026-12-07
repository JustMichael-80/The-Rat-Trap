"""Delayed delivery never grows past its budget or discards existing evidence."""
import tempfile
import unittest
from pathlib import Path
from agent_audit.service import queue_delivery


class QueueBudgetCase(unittest.TestCase):
    def test_byte_limit_and_dedup_preserve_previous_evidence(self):
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder)
            queue_delivery(root,b'original',max_bytes=8,max_files=1)
            queue_delivery(root,b'original',max_bytes=8,max_files=1)
            before={p.name:p.read_bytes() for p in (root/'spool').glob('*.json')}
            with self.assertRaisesRegex(ValueError,'limit reached'):
                queue_delivery(root,b'next',max_bytes=8,max_files=10)
            self.assertEqual(before,{p.name:p.read_bytes() for p in (root/'spool').glob('*.json')})

    def test_file_limit_and_symlink_are_rejected(self):
        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder)
            queue_delivery(root,b'one',max_bytes=100,max_files=1)
            with self.assertRaisesRegex(ValueError,'limit reached'):
                queue_delivery(root,b'two',max_bytes=100,max_files=1)
            (root/'spool'/'link.json').symlink_to(root/'outside')
            with self.assertRaisesRegex(ValueError,'Unsafe'):
                queue_delivery(root,b'three')
