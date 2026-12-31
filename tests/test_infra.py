import io
from pathlib import Path
import tempfile
import tarfile
import unittest
from core.infra import Tool,digest


class Tools(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base=Path(tmp.name)
        self.tool=Tool(self.base,'restic')

    def make(self,version,name='restic',link=False):
        archive=self.base/'test.tar.gz'
        with tarfile.open(archive,'w:gz') as f:
            data=f'#!/bin/sh\necho restic {version}\n'.encode()
            item=tarfile.TarInfo(name)
            item.size=len(data)
            item.mode=0o755
            if link:
                item.type=tarfile.SYMTYPE
                item.linkname='other'
            f.addfile(item,io.BytesIO(data))
        return archive,version,digest(archive)

    def test_select(self):
        first=self.tool.install(*self.make('1.0.0'))
        with self.assertRaises(ValueError):
            self.tool.rollback()
        second=self.tool.install(*self.make('2.0.0'))
        self.assertNotEqual(first,second)
        self.assertEqual(self.tool.rollback(),first)
        self.assertEqual(self.tool.rollback(),second)
        second.write_bytes(b'changed')
        with self.assertRaises(ValueError):
            self.tool.status()
        self.assertEqual(self.tool.rollback(),first)
        self.assertIsNone(self.tool.status()['previous'])

    def test_reject(self):
        self.tool.install(*self.make('1.0.0'))
        old=self.tool.status()
        pkg,v,sha=self.make('1.0.1')
        for args in [(pkg,'2.0.0',sha),(pkg,v,'e'*64)]:
            with self.assertRaises(ValueError):
                self.tool.install(*args)
        for kwargs in [dict(name='../escape'),dict(link=True),dict(name='/abs')]:
            with self.assertRaises(ValueError):
                self.tool.install(*self.make('1.1.1',**kwargs))
        self.assertEqual(self.tool.status(),old)
