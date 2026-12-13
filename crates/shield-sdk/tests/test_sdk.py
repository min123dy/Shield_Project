"""Native integration checks. Run with a path to the built cdylib."""
from pathlib import Path
import os
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from shield import Shield, ShieldError


class NativeTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.source = self.root / "봄 여행"
        self.source.mkdir()
        self.item = self.source / "자료.txt"
        self.item.write_bytes(b"test contents\n")
        self.container = self.root / "봄 여행.SHD"
        self.key = self.root / "test.key"
        self.key.write_bytes(os.urandom(128))
        self.pw = bytearray("Café!Violet7_Apple2_Lake", "utf-8")

    def reject(self, code, fn, *args, **kwargs):
        with self.assertRaises(ShieldError) as err:
            fn(*args, **kwargs)
        self.assertEqual(err.exception.code, code, err.exception)
        self.assertEqual(sdk.last_message, str(err.exception))

    def test_bad_input(self):
        for bad in (b"", b"a\0b", b"\xff", b"x" * 257, b"\n"):
            self.reject(1, sdk.encrypt, self.source, self.container, bad)
        self.reject(1, sdk.encrypt, self.source, self.container, self.pw, pim=65)
        self.reject(1, sdk.encrypt, "wrong\0name", self.container, self.pw)
        self.reject(2, sdk.encrypt, self.source, self.container, b"weak")
        self.assertFalse(self.container.exists())

    def test_folder_and_keyfile(self):
        opts = dict(pim=0, key_file=self.key)
        out = sdk.encrypt(self.source, self.container, self.pw, **opts)
        self.assertEqual(out, self.container)
        before = out.read_bytes()
        self.reject(5, sdk.encrypt, self.source, out, self.pw, **opts)
        self.assertEqual(out.read_bytes(), before)
        self.reject(4, sdk.verify, out, b"wrong", **opts)
        self.assertIsNone(sdk.verify(out, "Cafe\u0301!Violet7_Apple2_Lake", **opts))
        restored = sdk.decrypt(out, self.root, self.pw, **opts)
        self.assertNotEqual(restored, self.source)
        self.assertEqual((restored / self.item.name).read_bytes(), self.item.read_bytes())
        self.assertEqual(self.item.read_bytes(), b"test contents\n")
        broken = self.root / "broken.shd"
        broken.write_bytes(before[:-1] + bytes([before[-1] ^ 1]))
        empty = self.root / "empty"
        empty.mkdir()
        self.reject(4, sdk.decrypt, broken, empty, self.pw, **opts)
        self.assertEqual(list(empty.iterdir()), [])


if __name__ == "__main__":
    sdk = Shield(sys.argv.pop(1))
    print("Shield", sdk.version)
    unittest.main(verbosity=2)
