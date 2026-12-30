"""A bounded reader of Mach-O files: one architecture, or the slices of a universal (fat) file."""

from __future__ import annotations

from . import limits
from .limits import BinaryError, fits, name_at, unpack

MH_ALLOW_STACK_EXECUTION, MH_PIE = 0x20000, 0x200000
LC_SEGMENT, LC_SYMTAB, LC_SEGMENT_64, LC_CODE_SIGNATURE, LC_RPATH = 0x1, 0x2, 0x19, 0x1D, 0x8000001C
LC_LIBRARIES = (0xC, 0x80000018, 0x8000001F)  # load, weak and re-exported libraries
VM_PROT_EXECUTE = 4
N_STAB, N_TYPE, N_EXT = 0xE0, 0x0E, 0x01

_MAGIC = {
    b"\xfe\xed\xfa\xce": (32, ">"),
    b"\xce\xfa\xed\xfe": (32, "<"),
    b"\xfe\xed\xfa\xcf": (64, ">"),
    b"\xcf\xfa\xed\xfe": (64, "<"),
}
_FAT = {b"\xca\xfe\xba\xbe": (20, ">IIIII"), b"\xca\xfe\xba\xbf": (32, ">IIQQII")}
_CPUS = {
    7: "x86",
    0x01000007: "x86_64",
    12: "arm",
    0x0100000C: "arm64",
    0x0200000C: "arm64_32",
    18: "ppc",
    0x01000012: "ppc64",
}
_KINDS = {
    1: "object",
    2: "executable",
    6: "shared-library",
    8: "bundle",
    9: "shared-library",
    10: "debug-symbols",
    11: "kernel-extension",
}


def parse(data: bytes) -> dict:
    """The facts of a Mach-O file of one architecture. BinaryError when its header cannot be read; a table
    that cannot be read becomes a sentence in ``limitations``."""
    found = _MAGIC.get(bytes(data[:4]))
    if not found:
        raise BinaryError("This file is not a Mach-O binary.")
    bits, order = found
    cpu, _subtype, kind, commands, size, flags = unpack(order + "IIIIII", data, 4)
    facts = {
        "format": "macho",
        "bits": bits,
        "architecture": _CPUS.get(cpu, ""),
        "kind": _KINDS.get(kind, "unknown"),
        "flags": flags,
        "segments": [],
        "libraries": [],
        "rpath": [],
        "imports": [],
        "names": set(),
        "symbol_table": False,
        "signed": False,
        "regions": [],
        "limitations": [],
    }
    _commands(data, bits, order, commands, size, facts)
    return facts


def slices(data: bytes) -> tuple[list[tuple[str, int, int]], list[str]]:
    """The (architecture, offset, size) of each slice of a universal file, and what could not be read."""
    found = _FAT.get(bytes(data[:4]))
    if not found:
        raise BinaryError("This file is not a universal Mach-O binary.")
    size, layout = found
    (stated,) = unpack(">I", data, 4)
    count = fits(data, 8, size, stated, limits.MAX_FAT_SLICES)
    notes = []
    if count < stated:
        notes.append("The universal Mach-O file states more slices than were read.")
    if not count:
        raise BinaryError("This universal Mach-O file holds no slice that can be read.")
    found = []
    for index in range(count):
        cpu, _subtype, offset, length = unpack(layout, data, 8 + index * size)[:4]
        if offset + length > len(data) or not length:
            notes.append("A slice of the universal Mach-O file reaches past the end of the file.")
            continue
        # Slices that share bytes would have the same bytes analysed once for each of them.
        if any(offset < start + taken and start < offset + length for _cpu, start, taken in found):
            notes.append(
                "A slice of the universal Mach-O file overlaps another one and was not analysed."
            )
            continue
        found.append((_CPUS.get(cpu, "") or f"cpu-{cpu & 0xFFFFFFFF:x}", offset, length))
    return found, notes


def _commands(data: bytes, bits: int, order: str, stated: int, size: int, facts: dict) -> None:
    def note(sentence: str) -> None:
        if sentence not in facts["limitations"]:
            facts["limitations"].append(sentence)

    offset = 28 if bits == 32 else 32
    end = min(len(data), offset + size)
    if stated > limits.MAX_LOAD_COMMANDS:
        note("The Mach-O file states more load commands than the limit; the rest was not read.")
    for _index in range(min(stated, limits.MAX_LOAD_COMMANDS)):
        if offset + 8 > end:
            return note("The load commands of the Mach-O file are cut short.")
        command, length = unpack(order + "II", data, offset)
        if length < 8 or offset + length > end:
            return note("The load commands of the Mach-O file are cut short.")
        try:
            _command(data, bits, order, command, offset, length, facts)
        except BinaryError:
            note("A load command of the Mach-O file is damaged and was not read.")
        offset += length


def _command(
    data: bytes, bits: int, order: str, command: int, offset: int, length: int, facts: dict
) -> None:
    body = data[offset : offset + length]
    if command in (LC_SEGMENT, LC_SEGMENT_64):
        layout = "16sIIIIiiII" if command == LC_SEGMENT else "16sQQQQiiII"
        name, _address, memory, start, stored, _maximum, initial, _sections, _flags = unpack(
            order + layout, body, 8
        )
        if len(facts["segments"]) < limits.MAX_SEGMENTS:
            name = name.split(b"\x00", 1)[0].decode("latin-1")
            facts["segments"].append({"name": name, "memory": memory, "protection": initial})
            if initial & VM_PROT_EXECUTE:
                facts["regions"].append((f"segment {name}", start, stored))
    elif command == LC_SYMTAB:
        table, count, names, names_size = unpack(order + "IIII", body, 8)
        if facts["symbol_table"]:  # a file has one; a second would only be read to spend time
            return
        facts["symbol_table"] = True
        _symbols(data, bits, order, table, count, names, names + names_size, facts)
    elif command == LC_CODE_SIGNATURE:
        facts["signed"] = True
    elif command == LC_RPATH or command in LC_LIBRARIES:
        (start,) = unpack(order + "I", body, 8)
        key = "rpath" if command == LC_RPATH else "libraries"
        if len(facts[key]) < limits.MAX_PATHS:
            facts[key].append(name_at(body, start))


def _symbols(
    data: bytes,
    bits: int,
    order: str,
    table: int,
    stated: int,
    names: int,
    names_end: int,
    facts: dict,
) -> None:
    size = 12 if bits == 32 else 16
    count = fits(data, table, size, stated, limits.MAX_SYMBOLS)
    if count < stated:
        facts["limitations"].append(
            "The symbol table of the Mach-O file is cut short or over the limit."
        )
    imports = set(facts["imports"])
    for index in range(count):
        place, kind = unpack(order + "IB", data, table + index * size)
        if kind & N_STAB or not place:
            continue
        name = name_at(data, names + place, names_end)
        if not name:
            continue
        facts["names"].add(name)
        if kind & N_EXT and not kind & N_TYPE:
            imports.add(name)
    facts["imports"] = sorted(imports)
