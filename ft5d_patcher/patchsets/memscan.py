"""FT-5D / FT-5DR MAIN v1.21 (USA): show live info during plain memory scan.

During plain memory scan the main display shows the live frequency, channel
number, mode and memory name instead of the fixed "MEM SCAN" banner.  VFO, PMG,
MTN and PMS scans keep their behaviour.  Patches are cumulative (fix2 needs fix1...).

State structure (pointer in er0), as found by reverse engineering:
    (1,er0)    == 3   scan band
    (5,er0)           scan type: 0 and 2 plain memory scan, 1 VFO, 3 MTN, 4 PMS, 5 other
    (0x57,er0) != 0   programmable memory group (PMG) scan
`r4l` is the scratch register the original code also uses for these tests.
"""
from ..registry import patch

P = "ft5d-main-121-usa"
LD1, LD5, LD57 = 1, 5, 0x57


@patch("memscan-fix1", P, description="plain memory scan takes the live display path, not the MEM SCAN banner (PMG keeps the banner)")
def fix1(img):
    # 7452: cmp #0 / beq 7490 / cmp #2 / beq 7490   (types 0 and 2 -> banner)
    def t(a):
        a.mov_b_load(LD57); a.beq("live")
        a.mov_b_load(LD5); a.cmp_b(0); a.beq("ban"); a.cmp_b(2); a.beq("ban")
        a.label("live"); a.jmp(0x745A)
        a.label("ban"); a.jmp(0x7490)
    img.hook(0x7452, "ac00473aac024736", t)


@patch("memscan-fix2", P, requires=["memscan-fix1"], description="don't blank the row (frequency / channel number) during plain memory scan")
def fix2(img):
    # 4ac6: if band==3 { jsr 0xcea4 (blank row); rts }  -- skip the wipe for plain memory scan
    def t(a):
        a.mov_b_load(LD1); a.cmp_b(3); a.bne("c")
        a.mov_b_load(LD57); a.bne("w")
        a.mov_b_load(LD5); a.cmp_b(0); a.beq("c"); a.cmp_b(2); a.beq("c")
        a.label("w"); a.jsr(0xCEA4); a.rts()
        a.label("c"); a.jmp(0x4AD4)
    img.hook(0x4AC6, "6e0c0001ac0346065e00cea45470", t)


@patch("memscan-fix3", P, requires=["memscan-fix2"], description="draw the memory name during plain memory scan")
def fix3(img):
    # name-draw routine 0x74c0 has two early-outs for band==3 that the FT-3DR lacks;
    # keep them (bare rts, same as 0x7532) only for PMG and type 5.
    for site, cont, ex in ((0x74FC, 0x7504, "6e0c0001ac03472e"), (0x751E, 0x7526, "6e0c0001ac03470c")):
        def t(a, cont=cont):
            a.mov_b_load(LD1); a.cmp_b(3); a.bne("c")
            a.mov_b_load(LD57); a.bne("r")
            a.mov_b_load(LD5); a.cmp_b(5); a.beq("r")
            a.label("c"); a.jmp(cont)
            a.label("r"); a.rts()
        img.hook(site, ex, t)
    img.expect(0x7532, "5470")


@patch("memscan-fix4", P, requires=["memscan-fix3"], description="optional: also restore the two skipped name-draw calls (try if fix3 shows no name)")
def fix4(img):
    for site, cont, skip, ex in ((0x70B4, 0x70C4, 0x7156, "6e0c0005ac0058700098ac0258700092"),
                                 (0x72AC, 0x72BC, 0x7346, "6e0c0005ac00587000" "90ac02587000" "8a")):
        def t(a, cont=cont, skip=skip):
            a.mov_b_load(LD57); a.beq("c")
            a.mov_b_load(LD5); a.cmp_b(0); a.beq("s"); a.cmp_b(2); a.beq("s")
            a.label("c"); a.jmp(cont)
            a.label("s"); a.jmp(skip)
        img.hook(site, ex, t)
