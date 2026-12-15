import tempfile
from pathlib import Path
import sys
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'app'))
from netsec_log_cache import ParsedLogCache

class ParsedCache(unittest.TestCase):
    def test_reuse_invalidation_and_bounds(self):
        with tempfile.TemporaryDirectory() as td:
            p=Path(td)/'access.log'
            p.write_text('first\nsecond\n')
            calls=[]
            def lines(path):
                calls.append(path)
                return Path(path).read_text().splitlines()
            def parse(raw):
                return {'safe':raw[:1]}
            cache=ParsedLogCache(max_rows=3,max_files=1)
            self.assertEqual(list(cache.read(p,lines,parse)),[{'safe':'f'},{'safe':'s'}])
            self.assertEqual(list(cache.read(p,lines,parse)),[{'safe':'f'},{'safe':'s'}])
            self.assertEqual(len(calls),1)
            p.write_text('changed\n')
            self.assertEqual(list(cache.read(p,lines,parse)),[{'safe':'c'}])
            self.assertEqual(len(calls),2)
            p.write_text('a\nb\nc\nd\n')
            self.assertEqual(len(list(cache.read(p,lines,parse))),4)
            self.assertEqual(len(list(cache.read(p,lines,parse))),4)
            self.assertEqual(len(calls),4)
            self.assertLessEqual(cache.rows,3)
    def test_no_partial_file_cached(self):
        with tempfile.TemporaryDirectory() as td:
            p=Path(td)/'access.log';p.write_text('sample')
            calls=[]
            def broken(path):
                calls.append(path)
                yield 'first'
                raise OSError('read error')
            cache=ParsedLogCache()
            for _ in range(2):
                with self.assertRaises(OSError):
                    list(cache.read(p,broken,lambda r:r))
            self.assertEqual(len(calls),2)
            self.assertFalse(cache.entries)
