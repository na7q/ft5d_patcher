"""Minimal PE reader: find the firmware resource inside a Yaesu updater exe."""
import struct

FW_BLOB_SIZE = 4 + 0x100000 + 0x5C   # timestamp + ciphertext + metadata trailer


def _sections(d):
    pe = struct.unpack_from("<I", d, 0x3C)[0]
    if d[pe:pe + 4] != b"PE\0\0":
        raise ValueError("not a PE file")
    nsec = struct.unpack_from("<H", d, pe + 6)[0]
    optsz = struct.unpack_from("<H", d, pe + 20)[0]
    opt = pe + 24
    magic = struct.unpack_from("<H", d, opt)[0]
    ddir = opt + (96 if magic == 0x10B else 112)
    rsrc_rva, rsrc_size = struct.unpack_from("<II", d, ddir + 2 * 8)
    secs = []
    for i in range(nsec):
        o = opt + optsz + 40 * i
        vsz, va, rsz, raw = struct.unpack_from("<IIII", d, o + 8)
        secs.append((va, max(vsz, rsz), raw))
    return secs, rsrc_rva


def _rva2off(secs, rva):
    for va, sz, raw in secs:
        if va <= rva < va + sz:
            return raw + rva - va
    raise ValueError("RVA not mapped")


def find_firmware(d):
    """Return (file_offset, size) of the firmware resource (the one of the expected size)."""
    secs, rrva = _sections(d)
    base = _rva2off(secs, rrva)
    found = []

    def walk(off, depth):
        nent = sum(struct.unpack_from("<HH", d, off + 12))
        for i in range(nent):
            _, val = struct.unpack_from("<II", d, off + 16 + 8 * i)
            if val & 0x80000000:
                if depth < 3:
                    walk(base + (val & 0x7FFFFFFF), depth + 1)
            else:
                rva, size, _, _ = struct.unpack_from("<IIII", d, base + val)
                found.append((_rva2off(secs, rva), size))

    walk(base, 1)
    hits = [f for f in found if f[1] == FW_BLOB_SIZE]
    if len(hits) != 1:
        raise ValueError("expected exactly one firmware resource of %d bytes, found %d" % (FW_BLOB_SIZE, len(hits)))
    return hits[0]
