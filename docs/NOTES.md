# Technical notes

## Updater exe
32-bit Windows PE. The firmware is a resource (type 0x17) of 1,048,672 bytes:
`[4-byte LE Unix timestamp][0x100000 bytes ciphertext][0x5c-byte plaintext trailer]`.
The trailer holds ASCII fields (model "FT5DR(MAIN)", region "USA", version "1.21").
FT-5D v1.21 USA: resource at file offset 0x3d2a0.

## Cipher (reimplemented in `cipher.py`, checked against the updater's own routines)
* ECB, 8-byte blocks, bits MSB first, DES-style 16-round Feistel with **no** initial/final permutation.
* Standard-looking DES tables (E, P, PC2, shifts); S-boxes are stored as 4-byte bit windows read at an offset
  built by OR-ing `(bit<<k)+2` terms (reproduced literally).
* Key string = timestamp as `YYYYMMDDHHMMSS` (UTC), e.g. `20250912075649`.
* Key derivation: state=0; for each of 4 fixed 56-bit keys: state ^= next 8 key chars (zero padded), then
  state = Encrypt_{fixed key}(state). The data key is the first 56 bits of the final state, used directly as
  the C/D halves of the key schedule (no PC1).
* Updater routines (identical in 5D and 3D exes): init 0x4082c0, decrypt 0x408350, block 0x407980, schedule 0x407850.

## Image
H8S/2370, 1 MiB flash, reset vector at 0x20ac (FT-5D v1.21). Code ends at 0x7da90; 0xFF afterwards.

## FT-5D scan display (v1.21)
State struct at er0: `(1)==3` scan band; `(5)` scan type (0/2 memory, 1 VFO, 3 MTN, 4 PMS, 5 other);
`(0x57)!=0` PMG. Banner chooser 0xcdd6 (strings 0xce5e..). Status routine 0x7408 dispatches the banner at 0x7452.
Row wipe 0x4ac6 -> 0xcea4. Name draw 0x74c0 has two band==3 early-outs (0x74fc, 0x751e) and callers at
0x70b4 / 0x72ac that skip it for memory scan; none of these exist in the FT-3D firmware.
