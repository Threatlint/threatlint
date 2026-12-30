"""A bounded reader of PE files (Windows programs and libraries, 32-bit and 64-bit)."""

from __future__ import annotations

import re

from . import limits
from .limits import BinaryError, fits, name_at, unpack

HIGH_ENTROPY_VA, DYNAMIC_BASE, NX_COMPAT, NO_SEH, GUARD_CF = 0x20, 0x40, 0x100, 0x400, 0x4000
RELOCS_STRIPPED, EXECUTABLE_IMAGE, DLL = 0x1, 0x2, 0x2000
SECTION_EXECUTE, SECTION_WRITE = 0x20000000, 0x80000000
IMPORTS, SECURITY, DEBUG, LOAD_CONFIG, CLR = 1, 4, 6, 10, 14
CODEVIEW = 2

_MACHINES = {
    0x14C: "x86",
    0x8664: "x86_64",
    0x1C0: "arm",
    0x1C4: "arm",
    0xAA64: "aarch64",
    0x200: "ia64",
}
# Where the fields of the load configuration are, per word size: (offset, layout).
_COOKIE = {32: (60, "I"), 64: (88, "Q")}
_HANDLERS = {32: (64, "II"), 64: (96, "QQ")}
# What the Microsoft toolchain leaves in an image: its linker writes a "Rich" record between the DOS header
# and the PE header, and its programs load the Visual C++ runtime (msvcrt.dll is the one of Windows itself).
_RICH_WITHIN = 4096
_VC_RUNTIME = re.compile(r"(?:vcruntime|msvcp|msvcr)\d", re.IGNORECASE)


def parse(data: bytes) -> dict:
    """The facts of a PE file. BinaryError when its headers cannot be read; a table that cannot be read
    becomes a sentence in ``limitations``."""
    if len(data) < 64 or data[:2] != b"MZ":
        raise BinaryError("This file is not a PE binary.")
    (start,) = unpack("<I", data, 0x3C)
    if data[start : start + 4] != b"PE\x00\x00":
        raise BinaryError("This file starts like a Windows program but holds no PE header.")
    machine, sections, _time, _symbols, _count, optional_size, characteristics = unpack(
        "<HHIIIHH", data, start + 4
    )
    optional = start + 24
    (magic,) = unpack("<H", data, optional)
    bits = {0x10B: 32, 0x20B: 64}.get(magic)
    if not bits:
        raise BinaryError("This PE file states a header kind that does not exist.")
    (dll_characteristics,) = unpack("<H", data, optional + 70)
    directories_at = optional + (96 if bits == 32 else 112)
    (stated,) = unpack("<I", data, directories_at - 4)
    facts = {
        "format": "pe",
        "bits": bits,
        "architecture": _MACHINES.get(machine, ""),
        "kind": "shared-library"
        if characteristics & DLL
        else "executable"
        if characteristics & EXECUTABLE_IMAGE
        else "object",
        "characteristics": characteristics,
        "dll_characteristics": dll_characteristics,
        "sections": [],
        "libraries": [],
        "imports": [],
        "names": set(),
        "load_config": None,
        "msvc": False,
        "signed": False,
        "dotnet": False,
        "pdb": "",
        "regions": [],
        "limitations": [],
    }
    reader = _Reader(data, bits, facts)
    reader.directories(directories_at, stated, optional + optional_size)
    reader.sections(optional + optional_size, sections)
    for read in (reader.imports, reader.load_config, reader.debug):
        try:
            read()
        except BinaryError:
            reader.note("A table of the PE file is cut short or damaged and was not read in full.")
    facts["msvc"] = b"Rich" in data[64 : min(start, 64 + _RICH_WITHIN)] or any(
        _VC_RUNTIME.match(library) for library in facts["libraries"]
    )
    security, security_size = reader.directory(SECURITY)
    facts["signed"] = bool(security and security_size)
    if facts["signed"] and security + security_size > len(data):
        reader.note("The signature of the PE file reaches past the end of the file.")
    facts["dotnet"] = all(reader.directory(CLR))
    return facts


class _Reader:
    def __init__(self, data: bytes, bits: int, facts: dict) -> None:
        self.data, self.bits, self.facts = data, bits, facts
        self.tables: list[tuple[int, int]] = []

    def note(self, sentence: str) -> None:
        if sentence not in self.facts["limitations"]:
            self.facts["limitations"].append(sentence)

    def directory(self, index: int) -> tuple[int, int]:
        return self.tables[index] if index < len(self.tables) else (0, 0)

    def directories(self, offset: int, stated: int, end: int) -> None:
        inside = max(0, min(end, len(self.data)) - offset) // 8
        count = min(stated, limits.MAX_DATA_DIRECTORIES, inside) if offset >= 0 else 0
        if count < min(stated, limits.MAX_DATA_DIRECTORIES):
            self.note("The data directories of the PE file are cut short.")
        self.tables = [unpack("<II", self.data, offset + index * 8) for index in range(count)]

    def sections(self, offset: int, stated: int) -> None:
        count = fits(self.data, offset, 40, stated, limits.MAX_SECTIONS)
        if count < stated:
            self.note("The section table of the PE file is cut short or over the limit.")
        for index in range(count):
            name, size, address, stored, start, _a, _b, _c, flags = unpack(
                "<8sIIIIIIII", self.data, offset + index * 40
            )
            name = name.split(b"\x00", 1)[0].decode("latin-1")
            self.facts["sections"].append(
                {
                    "name": name,
                    "address": address,
                    "size": size,
                    "offset": start,
                    "stored": stored,
                    "flags": flags,
                }
            )
            if flags & SECTION_EXECUTE:
                self.facts["regions"].append((f"section {index}", start, stored))

    def offset(self, address: int) -> int:
        """The place in the file of a relative virtual address; BinaryError when no section holds it."""
        for section in self.facts["sections"]:
            inside = address - section["address"]
            if 0 <= inside < section["stored"]:
                return section["offset"] + inside
        raise BinaryError(limits.CUT_SHORT)

    def imports(self) -> None:
        address, size = self.directory(IMPORTS)
        if not address or not size:
            return
        table = self.offset(address)
        names: list[str] = []
        libraries = fits(self.data, table, 20, size // 20 + 1, limits.MAX_IMPORT_LIBRARIES)
        try:
            self._import_names(table, libraries, names)
        finally:
            self.facts["imports"] = sorted({name for name in names if name})
            self.facts["names"] = set(self.facts["imports"])

    def _import_names(self, table: int, libraries: int, names: list[str]) -> None:
        word, layout, ordinal = (4, "<I", 1 << 31) if self.bits == 32 else (8, "<Q", 1 << 63)
        budget = limits.MAX_IMPORTS
        for index in range(libraries):
            lookup, _time, _chain, name, thunks = unpack("<IIIII", self.data, table + index * 20)
            if not (lookup or name or thunks):
                break
            self.facts["libraries"].append(name_at(self.data, self.offset(name)))
            entries = self.offset(lookup or thunks)
            count = fits(self.data, entries, word, budget, budget)
            for position in range(count):
                (value,) = unpack(layout, self.data, entries + position * word)
                if not value:
                    break
                budget -= 1
                if not value & ordinal:
                    names.append(name_at(self.data, self.offset(value & 0x7FFFFFFF) + 2))
            if budget <= 0:
                self.note(
                    "The PE file imports more functions than the limit; the rest was not read."
                )
                break

    def load_config(self) -> None:
        address, size = self.directory(LOAD_CONFIG)
        if not address or not size:
            return
        start = self.offset(address)
        (stated,) = unpack("<I", self.data, start)
        config = {"cookie": 0, "handlers": 0}

        def field(place: int, layout: str) -> tuple:
            # A field the structure is too short for is not there; older linkers wrote shorter ones.
            if place + 4 > stated:
                return (0,) * len(layout)
            return unpack("<" + layout, self.data, start + place)

        (config["cookie"],) = field(*_COOKIE[self.bits])
        table, count = field(*_HANDLERS[self.bits])
        config["handlers"] = count if table else 0
        self.facts["load_config"] = config

    def debug(self) -> None:
        address, size = self.directory(DEBUG)
        if not address or not size:
            return
        start = self.offset(address)
        for index in range(fits(self.data, start, 28, size // 28, limits.MAX_DEBUG_ENTRIES)):
            row = unpack("<IIHHIIII", self.data, start + index * 28)
            kind, length, place = row[4], row[5], row[7]
            if kind == CODEVIEW and unpack("<4s", self.data, place) == (b"RSDS",):
                self.facts["pdb"] = name_at(self.data, place + 24, place + length)
                return
