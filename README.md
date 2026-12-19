# ft5d-patcher

Patch, repack and experiment with the **MAIN firmware inside Yaesu FT-5D/5DR (and FT-3D/3DR) updater exes**.
Included patch set: **show live frequency / channel / mode / memory name during plain memory scan**
instead of the fixed "MEM SCAN" banner (FT-5D MAIN v1.21 USA). VFO, PMG, MTN and PMS scan are unchanged.

> **Unofficial, use at your own risk.** A bad firmware can leave a radio unusable. Keep the official
> updater so you can flash stock firmware back. The patched exes keep Yaesu's original (now invalid)
> code signature, so Windows may warn. This repo contains no Yaesu firmware: you supply your own
> official `FT5D_MAIN_ver121(USA).exe`, which the tool modifies. Requires Python 3.8+, no packages.

## Use

```
python3 -m ft5d_patcher list
python3 -m ft5d_patcher info  "FT5D_MAIN_ver121(USA).exe"
python3 -m ft5d_patcher patch "FT5D_MAIN_ver121(USA).exe" --apply memscan-fix3 -o FT5D_MAIN_memscan.exe
```

Put the output exe next to `HMSEUSBDRIVER.exe`, `RComms.dll`, `RFP_USB_VB.dll` and run it like the official updater.
Patches are cumulative; `memscan-fix1` .. `fix3` is the recommended level, flash in order and stop at the first that works:

| patch | effect |
|---|---|
| memscan-fix1 | plain memory scan uses the live display path (row may be blank) |
| memscan-fix2 | + row is not wiped: frequency and channel number show |
| memscan-fix3 | + memory name draws |
| memscan-fix4 | optional extra: restores two skipped name-draw calls |

A run takes about 20 s (pure-Python cipher). The tool checks that the input is the exact expected firmware
(SHA-256 of the decrypted image), that every patched location holds the expected original bytes, that edits
don't overlap, and that the new ciphertext decrypts back to the patched image.

## Commands

| command | purpose |
|---|---|
| `info EXE` | firmware resource, key, detected profile |
| `dump EXE out.bin` | decrypt the 1 MiB firmware image (H8S/2370, flash address = file offset) |
| `disasm image.bin START END` | H8S disassembler (hex addresses) for finding patch sites |
| `patch EXE --apply NAME... [--patch-file my.py]` | apply patches, write new exe |
| `pack EXE image.bin -o out.exe` | encrypt **any** 1 MiB image into a copy of the updater |
| `list` | available patches |

## Writing a new feature

A patch is a Python function using `Image` helpers (see `examples/example_patch.py` and
`ft5d_patcher/patchsets/memscan.py`):

```python
from ft5d_patcher.registry import patch

@patch("my-feature", profile="ft5d-main-121-usa", requires=["memscan-fix3"])
def my_feature(img):
    img.hook(0x1234, "original bytes hex", lambda a: (a.jsr(0x5678), a.jmp(0x123c)))
```

Workflow: `dump` the image, `disasm` around the behaviour you want to change, copy the original bytes,
write a trampoline (`Asm` has the common H8S instructions; `a.raw("hex")` emits anything else), run `patch`.
`hook` replaces the original run with `jmp @trampoline`, so the run must be at least 4 bytes and no branch may
target its interior. New code goes into the erased flash after the end of code (profile `free_start`).
Bigger changes: `img.write(addr, hex, expect=hex)` for same-size edits, `img.alloc(build)` for new routines.

## Other firmware / completely different firmware

* **Another version or model with the same updater format** (FT-3D is already recognised for `dump`/`disasm`/`pack`):
  add a `Profile` in `profiles.py` (trailer text, SHA-256 of the decrypted image, free-flash address),
  then register patches against its id.
* **Your own firmware build** (assembled/compiled elsewhere for the H8S/2370, same memory map): produce a
  1,048,576-byte image and `pack` it into the updater. Nothing else in the exe needs to change; the
  key comes from the timestamp already in the exe. The official updater is what finally validates and flashes it,
  and nothing here can tell you whether a radio will boot an image, so test carefully.
* Reverse-engineering notes (container layout, cipher, key derivation, code addresses) are in `docs/NOTES.md`.

## Tests

`FT5D_EXE='FT5D_MAIN_ver121(USA).exe' python3 -m unittest -v tests.test_against_reference`
