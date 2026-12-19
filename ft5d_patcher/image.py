"""Editable firmware image with safety checks: every edit asserts the original
bytes, overlapping edits are refused, and new code goes into erased flash."""


class Image:
    def __init__(self, data, free_start):
        self.orig = bytes(data)
        self.b = bytearray(data)
        self.cursor = free_start          # next free address for trampolines / new code
        self.claimed = []                 # (start, end, what)
        self.log = []

    # -- helpers ----------------------------------------------------------------------
    def read(self, addr, n): return bytes(self.b[addr:addr + n])

    def expect(self, addr, hexstr):
        want = bytes.fromhex(hexstr.replace(" ", ""))
        got = self.orig[addr:addr + len(want)]
        if got != want:
            raise ValueError("unexpected original bytes at 0x%x: have %s, patch expects %s"
                             % (addr, got.hex(), want.hex()))

    def _claim(self, addr, n, what):
        for s, e, w in self.claimed:
            if addr < e and s < addr + n:
                raise ValueError("%s (0x%x-0x%x) overlaps %s (0x%x-0x%x)" % (what, addr, addr + n, w, s, e))
        self.claimed.append((addr, addr + n, what))

    # -- edits -------------------------------------------------------------------------
    def write(self, addr, hexstr, expect=None, what="write"):
        """Overwrite bytes in place. `expect` = hex of the original bytes (required for safety)."""
        data = bytes.fromhex(hexstr.replace(" ", ""))
        if expect is None:
            raise ValueError("write() needs expect=<original bytes hex>")
        self.expect(addr, expect)
        if len(bytes.fromhex(expect.replace(" ", ""))) != len(data):
            raise ValueError("replacement must be the same length as the original")
        self._claim(addr, len(data), what)
        self.b[addr:addr + len(data)] = data

    def alloc(self, build, what="new code"):
        """build(asm) emits code at the next free address; returns that address."""
        from .asm import Asm
        a = Asm(self.cursor)
        build(a)
        code = a.done()
        addr = self.cursor
        if self.orig[addr:addr + len(code)] != b"\xff" * len(code):
            raise ValueError("free area at 0x%x is not erased flash" % addr)
        self._claim(addr, len(code), what)
        self.b[addr:addr + len(code)] = code
        self.cursor += len(code) + (len(code) & 1)
        return addr

    def hook(self, addr, old_hex, build, what=None):
        """Replace the instructions `old_hex` at addr with `jmp @trampoline` (+nops).
        `build(asm)` writes the trampoline; it must end in jmp/rts/etc. so control never
        falls out of it, and must itself perform whatever the removed instructions did."""
        old = bytes.fromhex(old_hex.replace(" ", ""))
        if len(old) < 4 or len(old) % 2:
            raise ValueError("hooked run must be >= 4 bytes (a 4-byte jmp) and even-sized")
        self.expect(addr, old_hex)
        t = self.alloc(build, "trampoline for 0x%x" % addr)
        self._claim(addr, len(old), what or "hook at 0x%x" % addr)
        self.b[addr:addr + 4] = bytes.fromhex("5a%06x" % t)
        for i in range(4, len(old), 2):
            self.b[addr + i:addr + i + 2] = b"\x00\x00"
        self.log.append((addr, len(old), t))
        return t

    # -- reporting -----------------------------------------------------------------------
    def changed_runs(self):
        runs = []
        for i, (x, y) in enumerate(zip(self.orig, self.b)):
            if x != y:
                if runs and i == runs[-1][1]:
                    runs[-1][1] = i + 1
                else:
                    runs.append([i, i + 1])
        return runs

    def data(self): return bytes(self.b)
