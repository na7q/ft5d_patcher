"""Needs the official exe:  FT5D_EXE='FT5D_MAIN_ver121(USA).exe' python3 -m unittest -v tests.test_against_reference"""
import hashlib, os, unittest
from ft5d_patcher import cipher, cli, profiles, registry
from ft5d_patcher.image import Image

EXE = os.environ.get("FT5D_EXE")
SITES = [range(0x7452, 0x745A), range(0x4AC6, 0x4AD4), range(0x74FC, 0x7504), range(0x751E, 0x7526),
         range(0x70B4, 0x70C4), range(0x72AC, 0x72BC), range(0x7DAC0, 0x7DC00)]


@unittest.skipUnless(EXE, "set FT5D_EXE")
class Reference(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.exe, cls.off, cls.blob, cls.key, cls.prof = cli.load(EXE)
        cls.img = cipher.decrypt(cls.blob[4:4 + 0x100000], cls.key)

    def test_profile_key_hash(self):
        self.assertEqual(self.prof.id, "ft5d-main-121-usa")
        self.assertEqual(self.key, "20250912075649")
        self.assertEqual(hashlib.sha256(self.img).hexdigest(), self.prof.image_sha256)

    def test_cipher_roundtrip(self):
        self.assertEqual(cipher.encrypt(self.img, self.key), self.blob[4:4 + 0x100000])

    def test_patches_touch_only_their_sites(self):
        for name in ("memscan-fix1", "memscan-fix2", "memscan-fix3", "memscan-fix4"):
            im = Image(self.img, self.prof.free_start)
            for p in registry.resolve(self.prof.id, [name]):
                p.fn(im)
            for s, e in im.changed_runs():
                self.assertTrue(any(s in r and (e - 1) in r for r in SITES), (name, hex(s), hex(e)))

    def test_hook_refuses_wrong_bytes(self):
        im = Image(self.img, self.prof.free_start)
        with self.assertRaises(ValueError):
            im.hook(0x7452, "ac01473aac024736", lambda a: a.jmp(0x745A))


if __name__ == "__main__":
    unittest.main()
