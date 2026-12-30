"""Which kind of file the bytes are, told from their first bytes only."""

from __future__ import annotations

ELF = "elf"
PE = "pe"
MACHO = "macho"
MACHO_FAT = "macho-fat"
ZIP = "zip"
UNKNOWN = "unknown"

BINARIES = (ELF, PE, MACHO, MACHO_FAT)

_MACHO = (b"\xfe\xed\xfa\xce", b"\xce\xfa\xed\xfe", b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe")
_FAT = (b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf")
_ZIP = (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")
# A Java class file starts with the same four bytes as a universal Mach-O file. What follows is the number of
# slices there and the class file version here, and no class file version is below 45.
_FIRST_CLASS_VERSION = 45


def detect(data: bytes) -> str:
    """One of elf, pe, macho, macho-fat, zip, unknown."""
    head = bytes(data[:8])
    magic = head[:4]
    if magic == b"\x7fELF":
        return ELF
    if magic[:2] == b"MZ":
        return PE
    if magic in _MACHO:
        return MACHO
    if magic in _FAT and len(head) == 8:
        return MACHO_FAT if 0 < int.from_bytes(head[4:], "big") < _FIRST_CLASS_VERSION else UNKNOWN
    if magic in _ZIP:
        return ZIP
    return UNKNOWN
