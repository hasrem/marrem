import unittest, tempfile
from pathlib import Path
import file_crypto as fc
class TestFileCrypto(unittest.TestCase):
    def test_roundtrip_and_tamper(self):
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            (d/"a.txt").write_text("AOUN secret", encoding="utf-8")
            fc.generate_keypair(d/"a.priv", d/"a.pub")
            fc.encrypt_file(d/"a.txt", d/"a.pub", d/"a.enc")
            fc.decrypt_file(d/"a.enc", d/"a.priv", d/"a.dec")
            self.assertEqual((d/"a.dec").read_text(), "AOUN secret")
            b = bytearray((d/"a.enc").read_bytes()); b[-1] ^= 1; (d/"bad").write_bytes(b)
            with self.assertRaises(Exception):
                fc.decrypt_file(d/"bad", d/"a.priv", d/"bad.out")
if __name__ == "__main__":
    unittest.main()
