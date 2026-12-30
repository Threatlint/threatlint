"""Every bound of the binary analysis, the error it raises, and the bounded reads its parsers share.

The file and each string taken from it are written by an attacker. No parser trusts a count, an offset or a
size the file states: each one is checked against the length of the data and against a cap from this module
before it is used. The other modules read the caps as ``limits.NAME`` when they run.
"""

from __future__ import annotations

import struct

from threatlint.security_scanner.normalize import MAX_FINDINGS
from threatlint.security_scanner.snapshot import ScannerError

__all__ = ["MAX_FINDINGS", "BinaryError"]

MAX_BINARY_BYTES = 100 * 1024 * 1024

# ZIP-based containers. A member is analysed only when it is itself an ELF, PE or Mach-O file.
MAX_MEMBERS = 200
MAX_ENTRIES = 2000  # listed; an archive with more is read up to here
MAX_DIRECTORY_ENTRIES = (
    20_000  # zipfile makes an object for each entry, so more is refused before it is opened
)
# One member is held once beside the archive, and twice for a moment while it is read. All members
# together are 2.56 times the largest archive, and each is searched like a binary of its own, so the
# time one archive takes stays within a few times that of the largest single binary.
MAX_MEMBER_BYTES = 64 * 1024 * 1024
MAX_INFLATED_BYTES = 256 * 1024 * 1024
# A member that states it inflates to more than this many times its stored size is not inflated.
MAX_RATIO = 100
RATIO_FLOOR_BYTES = 1024 * 1024  # below this stated size the ratio says nothing

# Tables inside one binary.
MAX_SECTIONS = 512
MAX_SEGMENTS = 256
MAX_DYNAMIC_ENTRIES = 4096
MAX_SYMBOLS = 50_000
MAX_IMPORT_LIBRARIES = 256
MAX_IMPORTS = 10_000
MAX_LOAD_COMMANDS = 1024
MAX_FAT_SLICES = 16
MAX_DATA_DIRECTORIES = 16
MAX_DEBUG_ENTRIES = 16
MAX_PATHS = 64  # run paths and needed libraries kept from one binary
MAX_NAME_BYTES = 1024  # one name read from a string table

# Strings.
MIN_STRING = 6  # shorter runs are mostly chance in compiled code, and no pattern here matches one
MAX_STRING = 16_384  # a longer run of printable characters is read in pieces of this length
MAX_STRINGS = 500_000
MAX_STRING_BYTES = 32 * 1024 * 1024
MAX_ENTROPY_BYTES = 4 * 1024 * 1024  # of one executable section
MAX_ENTROPY_SAMPLED = 4 * MAX_ENTROPY_BYTES  # of all executable sections of one binary together
MIN_ENTROPY_BYTES = 2048
PACKED_ENTROPY = 7.2

# What goes into the result.
MAX_NAME = 200
MAX_MEMBER_PATH = 300
MAX_DETAIL = 800  # what normalize.redacted keeps of one text
MAX_TEXT_READ = 8 * MAX_DETAIL  # of one text, before it is cleaned and cut
MAX_EVIDENCE_NAMES = 40
MAX_OFFSETS = 10
MAX_HTTP_ENDPOINTS = 20
MAX_ENDPOINT = 120
MAX_ADDRESSES_READ = 100 * MAX_HTTP_ENDPOINTS  # different ones that are cleaned and compared
MAX_COMPONENTS = 200
MAX_HARDENING = 5000
MAX_LIMITATIONS = 50

# Checked between archive members and between the slices of a universal Mach-O file.
TIME_BUDGET_SECONDS = 120

CUT_SHORT = "The file is cut short or damaged."


class BinaryError(ScannerError):
    """The file cannot be analysed. The message is a plain sentence and never holds bytes of the file."""


def unpack(layout: str, data: bytes, offset: int) -> tuple:
    """The fields at offset; BinaryError when they are not all inside the data."""
    size = struct.calcsize(layout)
    if not isinstance(offset, int) or offset < 0 or offset + size > len(data):
        raise BinaryError(CUT_SHORT)
    return struct.unpack_from(layout, data, offset)


def span(data: bytes, offset: int, size: int) -> bytes:
    """The size bytes at offset; BinaryError when they are not all inside the data."""
    if offset < 0 or size < 0 or offset + size > len(data):
        raise BinaryError(CUT_SHORT)
    return data[offset : offset + size]


def fits(data: bytes, offset: int, size: int, count: int, cap: int) -> int:
    """How many of count entries of size bytes from offset are inside the data, at most cap."""
    if offset < 0 or offset >= len(data) or size <= 0 or count <= 0:
        return 0
    return max(0, min(count, cap, (len(data) - offset) // size))


def name_at(data: bytes, offset: int, end: int | None = None) -> str:
    """The NUL-terminated name at offset, at most MAX_NAME_BYTES long and not past end; "" outside the data."""
    stop = len(data) if end is None else min(end, len(data))
    if offset < 0 or offset >= stop:
        return ""
    stop = min(stop, offset + MAX_NAME_BYTES)
    found = data.find(b"\x00", offset, stop)
    return data[offset : stop if found < 0 else found].decode("latin-1")
