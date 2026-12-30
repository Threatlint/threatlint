"""A bounded reader of ELF files: the facts the checks need, and nothing is ever loaded or run."""

from __future__ import annotations

from . import limits
from .limits import BinaryError, fits, name_at, unpack

PT_LOAD, PT_DYNAMIC, PT_INTERP = 1, 2, 3
PT_GNU_STACK, PT_GNU_RELRO = 0x6474E551, 0x6474E552
PF_X, PF_W = 1, 2
SHT_SYMTAB, SHT_DYNSYM = 2, 11
DT_NULL, DT_NEEDED, DT_STRTAB, DT_SYMTAB, DT_STRSZ = 0, 1, 5, 6, 10
DT_RPATH, DT_TEXTREL, DT_BIND_NOW, DT_RUNPATH, DT_FLAGS, DT_FLAGS_1 = 15, 22, 24, 29, 30, 0x6FFFFFFB
DF_TEXTREL, DF_BIND_NOW, DF_1_NOW, DF_1_PIE = 0x4, 0x8, 0x1, 0x08000000

_KINDS = {1: "object", 2: "executable", 3: "shared-library", 4: "core"}
_MACHINES = {
    2: "sparc",
    3: "x86",
    8: "mips",
    20: "ppc",
    21: "ppc64",
    22: "s390x",
    40: "arm",
    43: "sparc64",
    62: "x86_64",
    183: "aarch64",
    243: "riscv",
    258: "loongarch",
}
# After the 16 identification bytes: type, machine, version, entry, phoff, shoff, flags, ehsize,
# phentsize, phnum, shentsize, shnum, shstrndx.
_HEADER = {32: "HHIIIIIHHHHHH", 64: "HHIQQQIHHHHHH"}
_SECTION = {32: "IIIIIIIIII", 64: "IIQQQQIIQQ"}


def parse(data: bytes) -> dict:
    """The facts of an ELF file. BinaryError when its header cannot be read; a table that cannot be read
    becomes a sentence in ``limitations``."""
    if len(data) < 16 or data[:4] != b"\x7fELF":
        raise BinaryError("This file is not an ELF binary.")
    bits = {1: 32, 2: 64}.get(data[4])
    order = {1: "<", 2: ">"}.get(data[5])
    if not bits or not order:
        raise BinaryError("This ELF file states a word size or byte order that does not exist.")
    header = unpack(order + _HEADER[bits], data, 16)
    kind, machine, _version, _entry, phoff, shoff, _flags = header[:7]
    _ehsize, phentsize, phnum, shentsize, shnum, shstrndx = header[7:]
    facts = {
        "format": "elf",
        "bits": bits,
        "architecture": _MACHINES.get(machine, ""),
        "kind": _KINDS.get(kind, "unknown"),
        "type": kind,
        "segments": [],
        "sections": [],
        "dynamic": None,
        "libraries": [],
        "rpath": [],
        "runpath": [],
        "imports": [],
        "names": set(),
        "symbols": False,
        "debug": False,
        "interpreter": False,
        "regions": [],
        "limitations": [],
    }
    reader = _Reader(data, bits, order, facts)
    reader.segments(phoff, phentsize, phnum)
    reader.sections(shoff, shentsize, shnum, shstrndx)
    reader.dynamic()
    reader.symbols()
    if kind == 3 and (facts["interpreter"] or (facts["dynamic"] or {}).get("pie")):
        facts["kind"] = "executable"
    return facts


class _Reader:
    def __init__(self, data: bytes, bits: int, order: str, facts: dict) -> None:
        self.data, self.bits, self.order, self.facts = data, bits, order, facts
        self.word = "I" if bits == 32 else "Q"
        self.symbol_table: tuple[int, int, int, int] | None = (
            None  # offset, count, names, names end
        )

    def note(self, sentence: str) -> None:
        if sentence not in self.facts["limitations"]:
            self.facts["limitations"].append(sentence)

    def segments(self, offset: int, size: int, stated: int) -> None:
        layout = self.order + ("IIIIIIII" if self.bits == 32 else "IIQQQQQQ")
        needed = 32 if self.bits == 32 else 56
        if not stated:
            return
        if size < needed:
            return self.note("The program header table of the ELF file could not be read.")
        count = fits(self.data, offset, size, stated, limits.MAX_SEGMENTS)
        if count < stated:
            self.note("The program header table of the ELF file is cut short or over the limit.")
        for index in range(count):
            row = unpack(layout, self.data, offset + index * size)
            if self.bits == 32:
                kind, start, address, _physical, stored, _memory, flags, _align = row
            else:
                kind, flags, start, address, _physical, stored, _memory, _align = row
            self.facts["segments"].append(
                {"type": kind, "flags": flags, "offset": start, "address": address, "size": stored}
            )
            if kind == PT_INTERP:
                self.facts["interpreter"] = True
            if kind == PT_LOAD and flags & PF_X:
                self.facts["regions"].append((f"segment {index}", start, stored))

    def sections(self, offset: int, size: int, stated: int, names_index: int) -> None:
        if not stated or not offset:
            return
        if size < (40 if self.bits == 32 else 64):
            return self.note("The section header table of the ELF file could not be read.")
        count = fits(self.data, offset, size, stated, limits.MAX_SECTIONS)
        if count < stated:
            self.note("The section header table of the ELF file is cut short or over the limit.")
        rows = [
            unpack(self.order + _SECTION[self.bits], self.data, offset + index * size)
            for index in range(count)
        ]
        names, names_end = 0, 0
        if 0 < names_index < count:
            names, names_end = rows[names_index][4], rows[names_index][4] + rows[names_index][5]
        for row in rows:
            name = name_at(self.data, names + row[0], names_end) if names else ""
            self.facts["sections"].append(
                {"name": name, "type": row[1], "offset": row[4], "size": row[5], "link": row[6]}
            )
            if row[1] == SHT_SYMTAB:
                self.facts["symbols"] = True
            if name.startswith((".debug_", ".zdebug_")):
                self.facts["debug"] = True

    def _offset(self, address: int) -> int:
        """The place in the file of an address in memory; -1 when no loaded segment holds it."""
        for segment in self.facts["segments"]:
            if segment["type"] == PT_LOAD and 0 <= address - segment["address"] < segment["size"]:
                return segment["offset"] + address - segment["address"]
        return -1

    def dynamic(self) -> None:
        segment = next((s for s in self.facts["segments"] if s["type"] == PT_DYNAMIC), None)
        if segment is None:
            return
        size = 8 if self.bits == 32 else 16
        stated = segment["size"] // size
        count = fits(self.data, segment["offset"], size, stated, limits.MAX_DYNAMIC_ENTRIES)
        if count < stated:
            self.note("The dynamic section of the ELF file is cut short or over the limit.")
        entries = []
        for index in range(count):
            tag, value = unpack(
                self.order + self.word * 2, self.data, segment["offset"] + index * size
            )
            if tag == DT_NULL:
                break
            entries.append((tag, value))
        first = {}
        for tag, value in entries:
            first.setdefault(tag, value)
        flags, flags_1 = first.get(DT_FLAGS, 0), first.get(DT_FLAGS_1, 0)
        self.facts["dynamic"] = {
            "bind_now": DT_BIND_NOW in first
            or bool(flags & DF_BIND_NOW)
            or bool(flags_1 & DF_1_NOW),
            "textrel": DT_TEXTREL in first or bool(flags & DF_TEXTREL),
            "pie": bool(flags_1 & DF_1_PIE),
        }
        names = self._offset(first.get(DT_STRTAB, -1))
        names_end = names + first.get(DT_STRSZ, 0)
        if names < 0:
            if any(tag in (DT_NEEDED, DT_RPATH, DT_RUNPATH) for tag, _value in entries):
                self.note("The dynamic string table of the ELF file could not be found.")
            return
        for tag, key in ((DT_NEEDED, "libraries"), (DT_RPATH, "rpath"), (DT_RUNPATH, "runpath")):
            values = [value for entry, value in entries if entry == tag][: limits.MAX_PATHS]
            self.facts[key] = [name_at(self.data, names + value, names_end) for value in values]
        table = self._offset(first.get(DT_SYMTAB, -1))
        entry = 16 if self.bits == 32 else 24
        if 0 <= table < names:  # the names follow the symbols, as every linker lays them out
            self.symbol_table = (table, (names - table) // entry, names, names_end)

    def symbols(self) -> None:
        tables = []
        for section in self.facts["sections"]:
            if section["type"] in (SHT_DYNSYM, SHT_SYMTAB):
                link = section["link"]
                names = self.facts["sections"][link] if link < len(self.facts["sections"]) else None
                if names:
                    tables.append(
                        (
                            section["type"] == SHT_DYNSYM,
                            section["offset"],
                            section["size"] // (16 if self.bits == 32 else 24),
                            names["offset"],
                            names["offset"] + names["size"],
                        )
                    )
        if not any(dynamic for dynamic, *_rest in tables) and self.symbol_table:
            tables.append((True, *self.symbol_table))
        budget = limits.MAX_SYMBOLS
        size = 16 if self.bits == 32 else 24
        imports = []
        for dynamic, offset, stated, names, names_end in tables:
            count = fits(self.data, offset, size, stated, budget)
            if count < stated:
                self.note("A symbol table of the ELF file is cut short or over the limit.")
            budget -= count
            for index in range(count):
                row = unpack(
                    self.order + ("IIIBBH" if self.bits == 32 else "IBBHQQ"),
                    self.data,
                    offset + index * size,
                )
                section = row[5] if self.bits == 32 else row[3]
                name = name_at(self.data, names + row[0], names_end) if row[0] else ""
                if not name:
                    continue
                self.facts["names"].add(name)
                if dynamic and section == 0:
                    imports.append(name)
        self.facts["imports"] = sorted(set(imports))
