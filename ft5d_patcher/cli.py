"""ft5d_patcher: unpack, patch, disassemble and repack Yaesu FT-5D/FT-3D MAIN updater exes."""
import argparse, datetime, hashlib, importlib.util, struct, sys

from . import cipher, pe, profiles, registry
from . import patchsets  # noqa: F401  (registers built-in patches)
from .image import Image

SLOW = "decrypting 1 MiB (about 20 s)..."


def load(path):
    exe = open(path, "rb").read()
    off, size = pe.find_firmware(exe)
    blob = exe[off:off + size]
    ts = struct.unpack_from("<I", blob, 0)[0]
    key = datetime.datetime.fromtimestamp(ts, datetime.timezone.utc).strftime("%Y%m%d%H%M%S")
    prof = profiles.match(blob[4 + 0x100000:])
    return exe, off, blob, key, prof


def decrypt_image(blob, key):
    return cipher.decrypt(blob[4:4 + 0x100000], key)


def verified_image(blob, key, prof):
    img = decrypt_image(blob, key)
    if prof is None:
        raise SystemExit("Unrecognised firmware (not a known profile). Use `dump`/`pack` for analysis, or add a profile.")
    if prof.image_sha256 and hashlib.sha256(img).hexdigest() != prof.image_sha256:
        raise SystemExit("Decrypted image does not match the known %s image; refusing." % prof.title)
    return img


def write_exe(exe, off, ct, path):
    out = bytearray(exe)
    out[off + 4:off + 4 + 0x100000] = ct
    open(path, "wb").write(out)


def load_patch_file(path):
    spec = importlib.util.spec_from_file_location("user_patch", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)        # the file registers its patches via @patch


def cmd_info(a):
    exe, off, blob, key, prof = load(a.exe)
    print("firmware resource: file offset 0x%x, %d bytes\nkey string: %s\nprofile: %s"
          % (off, len(blob), key, prof.title if prof else "UNKNOWN"))
    print("trailer:", blob[4 + 0x100000:].replace(b"\0", b" ").strip().decode("ascii", "replace"))


def cmd_list(a):
    for pid, d in registry.PATCHES.items():
        print(pid)
        for n, p in d.items():
            print("  %-16s %s%s" % (n, p.description, ("  [needs %s]" % ", ".join(p.requires)) if p.requires else ""))


def cmd_dump(a):
    exe, off, blob, key, prof = load(a.exe)
    print(SLOW)
    open(a.output, "wb").write(decrypt_image(blob, key))
    print("wrote", a.output)


def cmd_disasm(a):
    from .disasm import Dis
    img = open(a.image, "rb").read()
    print(Dis(img).listing(int(a.start, 16), int(a.end, 16)))


def cmd_pack(a):
    """Encrypt a raw 1 MiB image into a copy of the updater (for firmware built by other tools)."""
    exe, off, blob, key, prof = load(a.exe)
    new = open(a.image, "rb").read()
    if len(new) != 0x100000:
        raise SystemExit("image must be exactly 1048576 bytes")
    print("encrypting 1 MiB (about 20 s)...")
    write_exe(exe, off, cipher.encrypt(new, key), a.output)
    print("wrote", a.output)


def cmd_patch(a):
    for f in a.patch_file or []:
        load_patch_file(f)
    exe, off, blob, key, prof = load(a.exe)
    print(SLOW)
    img = verified_image(blob, key, prof)
    chain = registry.resolve(prof.id, a.apply)
    im = Image(img, prof.free_start)
    for p in chain:
        print("applying", p.name)
        p.fn(im)
    new = im.data()
    ct = cipher.reencrypt(blob[4:4 + 0x100000], img, new, key)
    if cipher.decrypt(ct, key) != new:     # full check of the result
        raise SystemExit("internal error: round-trip check failed")
    out = a.output or a.exe.rsplit(".", 1)[0] + "_patched.exe"
    write_exe(exe, off, ct, out)
    for s, e in im.changed_runs():
        print("  changed 0x%06x-0x%06x (%d bytes)" % (s, e, e - s))
    print("wrote", out, "\nKeep the original updater so you can restore stock firmware.")


def main(argv=None):
    ap = argparse.ArgumentParser(prog="ft5d_patcher", description=__doc__)
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("info", help="show firmware resource, key and detected profile"); s.add_argument("exe"); s.set_defaults(f=cmd_info)
    s = sub.add_parser("list", help="list available patches"); s.set_defaults(f=cmd_list)
    s = sub.add_parser("dump", help="decrypt the firmware image to a file"); s.add_argument("exe"); s.add_argument("output"); s.set_defaults(f=cmd_dump)
    s = sub.add_parser("disasm", help="disassemble H8S code: disasm image.bin START END (hex)"); s.add_argument("image"); s.add_argument("start"); s.add_argument("end"); s.set_defaults(f=cmd_disasm)
    s = sub.add_parser("pack", help="encrypt a raw 1 MiB image into a copy of the updater"); s.add_argument("exe"); s.add_argument("image"); s.add_argument("-o", "--output", required=True); s.set_defaults(f=cmd_pack)
    s = sub.add_parser("patch", help="apply patches and write a new updater exe")
    s.add_argument("exe"); s.add_argument("--apply", nargs="+", required=True, metavar="PATCH")
    s.add_argument("--patch-file", action="append", metavar="FILE.py", help="extra patch definitions (Python)")
    s.add_argument("-o", "--output"); s.set_defaults(f=cmd_patch)
    a = ap.parse_args(argv)
    a.f(a)
    return 0


if __name__ == "__main__":
    sys.exit(main())
