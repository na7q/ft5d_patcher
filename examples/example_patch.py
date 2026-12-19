r"""Template for your own patch.  Run:

    python3 -m ft5d_patcher patch FT5D_MAIN_ver121\(USA\).exe --patch-file examples/example_patch.py --apply example-passthrough -o out.exe

This one changes no behaviour: it moves the 4 compare/branch instructions at 0x7452
into a trampoline that does exactly the same thing.  It shows the whole workflow:
  1. find the code with `dump` + `disasm`
  2. copy the original bytes you replace (the tool refuses to patch if they differ)
  3. write the replacement as a trampoline; it must do what the removed code did
     and then jump back to the instruction after the hooked run.
"""
from ft5d_patcher.registry import patch


@patch("example-passthrough", profile="ft5d-main-121-usa", description="no-op demo of a hook")
def passthrough(img):
    def tramp(a):
        a.cmp_b(0); a.beq("ban")      # same as the original: cmp #0 / beq 7490
        a.cmp_b(2); a.beq("ban")      #                       cmp #2 / beq 7490
        a.jmp(0x745A)                 # original fall-through target
        a.label("ban"); a.jmp(0x7490)
    #          address  original bytes being replaced   trampoline
    img.hook(0x7452, "ac00473aac024736", tramp)
