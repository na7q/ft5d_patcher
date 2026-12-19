"""Known firmware profiles.  To support another Yaesu updater, add a Profile:
find its blob (see `info`), note the trailer text and the SHA-256 of the decrypted image."""
from dataclasses import dataclass


@dataclass
class Profile:
    id: str
    title: str
    trailer_marks: tuple          # byte strings that must all appear in the metadata trailer
    image_sha256: str             # SHA-256 of the decrypted 1 MiB image ('' = unknown)
    free_start: int               # first erased-flash address safe for new code


PROFILES = [
    Profile("ft5d-main-121-usa", "FT-5D/5DR MAIN v1.21 (USA)",
            (b"FT5DR(MAIN)", b"USA", b"1.21"),
            "701c8394e7c293459f039370b193443ac0028013663dd6fc5740ce9eeebda3b6", 0x7DAC0),
    Profile("ft3d-main-102-usa", "FT-3D/3DR MAIN v1.02 (USA)   [analysis / repack only, no patches yet]",
            (b"FT3DR(MAIN)", b"USA", b"1.02"),
            "81b0a1d3bf8ab6e097895f861147e1a1746cfc57354327298d72f46b6038ca60", 0),
]


def match(trailer):
    for p in PROFILES:
        if all(m in trailer for m in p.trailer_marks):
            return p
    return None
