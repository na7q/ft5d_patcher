"""Tiny H8S assembler for writing trampolines.  Extend with more helpers as needed;
`raw(hex)` always works for anything not covered (use `ft5d_patcher disasm` to check it)."""


class Asm:
    BEQ, BNE, BRA = 7, 6, 0          # condition-code nibbles of the 8-bit `bcc` opcodes (0x4n)

    def __init__(self, base):
        self.base, self.b, self.lab, self.fix = base, bytearray(), {}, []

    @property
    def pc(self):
        return self.base + len(self.b)

    def label(self, n): self.lab[n] = self.pc
    def raw(self, h): self.b += bytes.fromhex(h.replace(" ", ""))
    def nop(self): self.raw("0000")
    def rts(self): self.raw("5470")
    def jmp(self, a): self.raw("5a%06x" % a)          # jmp @a:24
    def jsr(self, a): self.raw("5e%06x" % a)          # jsr @a:24
    def cmp_b(self, n): self.raw("ac%02x" % n)        # cmp.b #n,r4l
    def mov_b_load(self, off): self.raw("6e0c%04x" % off)   # mov.b @(off,er0),r4l

    def bcc(self, cc, label):
        """8-bit relative conditional branch to a label in this routine."""
        self.fix.append((len(self.b), label))
        self.raw("%02x00" % (0x40 + cc))

    def beq(self, l): self.bcc(self.BEQ, l)
    def bne(self, l): self.bcc(self.BNE, l)
    def bra(self, l): self.bcc(self.BRA, l)

    def done(self):
        for pos, lab in self.fix:
            disp = self.lab[lab] - (self.base + pos + 2)
            if not -128 <= disp <= 127:
                raise ValueError("branch to %r out of 8-bit range (%d)" % (lab, disp))
            self.b[pos + 1] = disp & 0xFF
        return bytes(self.b)
