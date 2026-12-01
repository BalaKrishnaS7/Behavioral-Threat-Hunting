"""Exercise the tailer's start, acknowledgement and rotation behavior on real files."""

import os
import sys
import unittest
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from sentinel_core.ingestion import tail_file


class IngestionTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.source = Path(temp.name) / 'access.log'
        self.cursor = Path(temp.name) / 'position.json'

    def test_late_input_and_partial_record(self):
        def nginx_starts(_delay):
            if not self.source.exists():
                self.source.write_bytes(b'first')
            else:
                with self.source.open('ab') as output:
                    output.write(b' request\n')
        with patch('sentinel_core.ingestion.time.sleep', side_effect=nginx_starts) as waits:
            with closing(tail_file(self.source, self.cursor)) as lines:
                self.assertEqual(next(lines), 'first request')
            self.assertEqual(waits.call_count, 2)

    def test_resume_only_acknowledged_complete_lines(self):
        self.source.write_bytes(b'one\ntwo\n')
        with closing(tail_file(self.source, self.cursor)) as lines:
            self.assertEqual(next(lines), 'one')
            self.assertEqual(next(lines), 'two')
        with closing(tail_file(self.source, self.cursor)) as lines:
            self.assertEqual(next(lines), 'two')

    def test_copy_truncate(self):
        self.source.write_bytes(b'long first line\n')
        with closing(tail_file(self.source, self.cursor)) as lines:
            self.assertEqual(next(lines), 'long first line')
            self.source.write_bytes(b'new\n')
            self.assertEqual(next(lines), 'new')

    @unittest.skipIf(os.name == 'nt', 'Windows denies renaming a file while it is open')
    def test_renamed_log_reads_new_file_from_start(self):
        self.source.write_bytes(b'old\n')
        with closing(tail_file(self.source, self.cursor)) as lines:
            self.assertEqual(next(lines), 'old')
            self.source.rename(self.source.with_suffix('.1'))
            self.source.write_bytes(b'new\n')
            self.assertEqual(next(lines), 'new')
