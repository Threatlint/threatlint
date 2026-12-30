"""Small synthetic ELF, PE, Mach-O and ZIP files for the binary analysis tests, built in code.

Each builder makes a well-formed file with every hardening property on, and has one switch per property to
turn it off. Nothing here is a real program: the "code" is the payload bytes the caller gives. No binary file
is committed (see "Keep the tests lean" in docs/development.md).
"""

from __future__ import annotations

import io
import struct
import zipfile

# --------------------------------------------------------------------------------------------- ELF

_ELF_KINDS = {"object": 1, "exec": 2, "pie": 3, "library": 3}


def elf(
    bits: int = 64,
    *,
    kind: str = "pie",
    nx: bool | None = True,
    relro: str = "full",
    canary: bool = True,
    fortify: bool = True,
    wx: bool = False,
    textrel: bool = False,
    rpath: str | None = None,
    runpath: str | None = None,
    stripped: bool = True,
    debug: bool = False,
    dynamic: bool = True,
    imports: tuple[str, ...] = ("printf",),
    libraries: tuple[str, ...] = ("libc.so.6",),
    defined: tuple[str, ...] = (),
    payload: bytes = b"",
    order: str = "<",
    machine: int | None = None,
) -> bytes:
    """An ELF file. kind: pie, exec, library or object. nx None leaves PT_GNU_STACK out. relro: full,
    partial or none. dynamic False makes a statically linked file. defined names functions the file
    holds itself, in a symbol table of its own."""
    wide = bits == 64
    word = "Q" if wide else "I"
    names = list(imports)
    names.append("__stack_chk_fail" if canary else "abort")
    names.append("__memcpy_chk" if fortify else "memcpy")

    strings = bytearray(b"\x00")

    def name(text: str) -> int:
        offset = len(strings)
        strings.extend(text.encode() + b"\x00")
        return offset

    entries: list[tuple[int, int]] = []
    symbols = bytearray(struct.pack(order + ("IBBHQQ" if wide else "IIIBBH"), 0, 0, 0, 0, 0, 0))
    if dynamic:
        entries += [(1, name(library)) for library in libraries]
        for symbol in names:
            place = name(symbol)
            row = (place, 0x12, 0, 0, 0, 0) if wide else (place, 0, 0, 0x12, 0, 0)
            symbols += struct.pack(order + ("IBBHQQ" if wide else "IIIBBH"), *row)
        if rpath is not None:
            entries.append((15, name(rpath)))
        if runpath is not None:
            entries.append((29, name(runpath)))
        if relro == "full":
            entries.append((30, 0x8))
        if textrel:
            entries.append((22, 0))

    own = bytearray(symbols[: 24 if wide else 16])
    for symbol in defined:
        place = name(symbol)
        row = (place, 0x12, 0, 1, 0x1000, 0) if wide else (place, 0x1000, 0, 0x12, 0, 1)
        own += struct.pack(order + ("IBBHQQ" if wide else "IIIBBH"), *row)

    header_size, segment_size, section_size = (64, 56, 64) if wide else (52, 32, 40)
    interpreter = b"/lib/ld.so\x00" if kind in ("pie", "exec") and dynamic else b""
    segment_kinds = ["load"]
    if interpreter:
        segment_kinds.append("interp")
    if dynamic:
        segment_kinds.append("dynamic")
    if nx is not None:
        segment_kinds.append("stack")
    if relro != "none":
        segment_kinds.append("relro")
    if kind == "object":
        segment_kinds = []

    blobs: dict[str, tuple[int, int]] = {}
    body = bytearray()
    start = header_size + len(segment_kinds) * segment_size

    def place(label: str, content: bytes) -> None:
        blobs[label] = (start + len(body), len(content))
        body.extend(content)

    place(".interp", interpreter)
    place(".dynstr", bytes(strings))
    place(".dynsym", bytes(symbols) if dynamic else b"")
    strings_at, symbols_at = blobs[".dynstr"][0], blobs[".dynsym"][0]
    table = [*entries, (5, strings_at), (10, len(strings)), (6, symbols_at), (0, 0)]
    place(
        ".dynamic",
        b"".join(struct.pack(order + word * 2, *entry) for entry in table) if dynamic else b"",
    )
    place(".rodata", payload or b"\x00" * 16)
    place(".symtab", bytes(own) if defined or not stripped else b"")
    place(".debug_info", b"\x00" * 8 if debug else b"")
    section_names = bytearray(b"\x00")
    kinds = {".dynstr": 3, ".dynsym": 11, ".dynamic": 6, ".symtab": 2}
    present = [label for label, (_offset, size) in blobs.items() if size]
    rows = [(0, 0, 0, 0, 0)]
    for label in present:
        link = present.index(".dynstr") + 1 if label in (".dynsym", ".symtab") else 0
        rows.append((len(section_names), kinds.get(label, 1), *blobs[label], link))
        section_names.extend(label.encode() + b"\x00")
    rows.append((len(section_names), 3, start + len(body), len(section_names) + 10, 0))
    section_names.extend(b".shstrtab\x00")
    body.extend(section_names)
    sections_at = start + len(body)
    total = sections_at + len(rows) * section_size

    def segment(label: str) -> bytes:
        kind_, flags, offset, size = {
            "load": (1, 7 if wx else 5, 0, total),
            "interp": (3, 4, *blobs[".interp"]),
            "dynamic": (2, 6, *blobs[".dynamic"]),
            "stack": (0x6474E551, 7 if nx is False else 6, 0, 0),
            "relro": (0x6474E552, 4, *blobs[".dynamic"]),
        }[label]
        if wide:
            return struct.pack(
                order + "IIQQQQQQ", kind_, flags, offset, offset, offset, size, size, 1
            )
        return struct.pack(order + "IIIIIIII", kind_, offset, offset, offset, size, size, flags, 1)

    identification = (
        b"\x7fELF" + bytes([2 if wide else 1, 1 if order == "<" else 2, 1]) + b"\x00" * 9
    )
    header = identification + struct.pack(
        order + ("HHIQQQIHHHHHH" if wide else "HHIIIIIHHHHHH"),
        _ELF_KINDS[kind],
        machine if machine is not None else (62 if wide else 3),
        1,
        0x1000,
        header_size if segment_kinds else 0,
        sections_at,
        0,
        header_size,
        segment_size,
        len(segment_kinds),
        section_size,
        len(rows),
        len(rows) - 1,
    )
    headers = b"".join(
        struct.pack(order + "IIQQQQIIQQ", name_, kind_, 0, 0, offset, size, link, 0, 1, 0)
        if wide
        else struct.pack(order + "IIIIIIIIII", name_, kind_, 0, 0, offset, size, link, 0, 1, 0)
        for name_, kind_, offset, size, link in rows
    )
    return header + b"".join(segment(label) for label in segment_kinds) + bytes(body) + headers


# ---------------------------------------------------------------------------------------------- PE


def pe(
    bits: int = 64,
    *,
    aslr: bool = True,
    high_entropy: bool = True,
    dep: bool = True,
    cfg: bool = True,
    safeseh: bool = True,
    no_seh: bool = False,
    gs: bool = True,
    signed: bool = True,
    wx: bool = False,
    pdb: str = "",
    dotnet: bool = False,
    dll: bool = False,
    load_config: bool | str = True,
    relocs_stripped: bool = False,
    imports: dict[str, tuple[str, ...]] | None = None,
    payload: bytes = b"",
    toolchain: str = "msvc",
    executable: bool = True,
) -> bytes:
    """A PE file (PE32 for bits 32, PE32+ for 64) with a code section and a data section. load_config
    "lost" states a load configuration where the file has no bytes. toolchain msvc leaves the record
    the Microsoft linker writes before the PE header; any other leaves none. executable False makes
    the first section data, as in a library that holds only resources."""
    wide = bits == 64
    imports = {"KERNEL32.dll": ("ExitProcess",)} if imports is None else imports
    optional_size = 240 if wide else 224
    code = (payload or b"\xc3").ljust(0x200, b"\x00")
    code += b"\x00" * (-len(code) % 0x200)
    code_address = 0x1000
    data_address = code_address + (len(code) + 0xFFF) // 0x1000 * 0x1000
    data_offset = 0x200 + len(code)
    data = bytearray()
    directories = [(0, 0)] * 16

    def add(content: bytes) -> int:
        """Put content into the data section; its relative virtual address."""
        address = data_address + len(data)
        data.extend(content + b"\x00" * (-len(content) % 4))
        return address

    if imports:
        thunk = 8 if wide else 4
        table_size = 20 * (len(imports) + 1)
        cursor = table_size
        descriptors, tail = bytearray(), bytearray()
        for library, functions in imports.items():
            thunks_at = cursor
            names_at = thunks_at + thunk * (len(functions) + 1)
            hints, values = bytearray(), []
            for function in functions:
                values.append(data_address + names_at + len(hints))
                hints += b"\x00\x00" + function.encode() + b"\x00"
            library_at = names_at + len(hints)
            block = b"".join(struct.pack("<Q" if wide else "<I", value) for value in [*values, 0])
            block += bytes(hints) + library.encode() + b"\x00"
            block += b"\x00" * (-len(block) % 4)
            descriptors += struct.pack(
                "<IIIII",
                data_address + thunks_at,
                0,
                0,
                data_address + library_at,
                data_address + thunks_at,
            )
            tail += block
            cursor += len(block)
        directories[1] = (add(bytes(descriptors) + b"\x00" * 20 + bytes(tail)), table_size)
    if load_config == "lost":
        directories[10] = (0x7FFF0000, 148 if wide else 92)
    elif load_config:
        config = bytearray(148 if wide else 92)
        struct.pack_into("<I", config, 0, len(config))
        if wide:
            struct.pack_into("<Q", config, 88, 0x140003000 if gs else 0)
            struct.pack_into("<I", config, 144, 0x100 if cfg else 0)
        else:
            struct.pack_into("<I", config, 60, 0x403000 if gs else 0)
            struct.pack_into("<II", config, 64, *((0x402000, 1) if safeseh else (0, 0)))
            struct.pack_into("<I", config, 88, 0x100 if cfg else 0)
        directories[10] = (add(bytes(config)), len(config))
    if pdb:
        record = b"RSDS" + b"\x11" * 16 + struct.pack("<I", 1) + pdb.encode() + b"\x00"
        record_address = add(record)
        entry = struct.pack(
            "<IIHHIIII",
            0,
            0,
            0,
            0,
            2,
            len(record),
            record_address,
            data_offset + record_address - data_address,
        )
        directories[6] = (add(entry), len(entry))
    if dotnet:
        directories[14] = (add(struct.pack("<IHH", 72, 2, 5) + b"\x00" * 64), 72)
    data.extend(b"\x00" * (-len(data) % 0x200) or b"\x00" * 0x200 * (not data))
    signature = (
        struct.pack("<IHH", 24, 0x0200, 0x0002) + b"test-signature\x00\x00" if signed else b""
    )
    if signed:
        directories[4] = (data_offset + len(data), len(signature))

    flags = (
        (0x20 if high_entropy and wide else 0)
        | (0x40 if aslr else 0)
        | (0x100 if dep else 0)
        | (0x400 if no_seh else 0)
        | (0x4000 if cfg else 0)
    )
    optional = bytearray(optional_size)
    struct.pack_into("<H", optional, 0, 0x20B if wide else 0x10B)
    struct.pack_into("<I", optional, 16, code_address)
    struct.pack_into("<II", optional, 32, 0x1000, 0x200)
    struct.pack_into("<II", optional, 56, data_address + 0x1000, 0x200)
    struct.pack_into("<HH", optional, 68, 3, flags)
    struct.pack_into("<I", optional, 108 if wide else 92, 16)
    for index, entry in enumerate(directories):
        struct.pack_into("<II", optional, (112 if wide else 96) + index * 8, *entry)
    characteristics = (
        0x2 | (0x2000 if dll else 0) | (0x1 if relocs_stripped else 0) | (0 if wide else 0x100)
    )
    coff = struct.pack(
        "<HHIIIHH", 0x8664 if wide else 0x14C, 2, 0, 0, 0, optional_size, characteristics
    )
    code_flags = (0x60000020 if executable else 0x40000040) | (0x80000000 if wx else 0)
    sections = struct.pack(
        "<8sIIIIIIII", b".text", len(code), code_address, len(code), 0x200, 0, 0, 0, code_flags
    ) + struct.pack(
        "<8sIIIIIIII",
        b".rdata",
        len(data),
        data_address,
        len(data),
        data_offset,
        0,
        0,
        0,
        0x40000040,
    )
    stub = (b"Rich" + b"\x00" * 4).rjust(64, b"\x00") if toolchain == "msvc" else b""
    dos = b"MZ" + b"\x00" * 58 + struct.pack("<I", 64 + len(stub))
    headers = dos + stub + b"PE\x00\x00" + coff + bytes(optional) + sections
    return headers.ljust(0x200, b"\x00") + code + bytes(data) + signature


# ------------------------------------------------------------------------------------------ Mach-O

_MACHO_KINDS = {"object": 1, "executable": 2, "library": 6}
CPU_X86_64, CPU_ARM64, CPU_X86 = 0x01000007, 0x0100000C, 7


def macho(
    bits: int = 64,
    *,
    kind: str = "executable",
    pie: bool = True,
    stack_exec: bool = False,
    canary: bool = True,
    signed: bool = True,
    rpaths: tuple[str, ...] = (),
    pagezero: bool = True,
    imports: tuple[str, ...] = ("_printf",),
    cpu: int | None = None,
    payload: bytes = b"",
    order: str = "<",
) -> bytes:
    """A Mach-O file of one architecture. kind: executable, library or object."""
    wide = bits == 64
    names = [*imports, "___stack_chk_fail" if canary else "_abort"]
    strings = bytearray(b"\x00")
    symbols = bytearray()
    for symbol in names:
        symbols += struct.pack(order + ("IBBHQ" if wide else "IBBHI"), len(strings), 0x01, 0, 0, 0)
        strings.extend(symbol.encode() + b"\x00")
    signature = b"test-signature\x00\x00" if signed else b""
    tail_parts = [bytes(symbols), bytes(strings), payload, signature]

    def text(value: str, head: int) -> bytes:
        content = value.encode() + b"\x00"
        return content + b"\x00" * (-(head + len(content)) % 8)

    def commands(base: int) -> list[bytes]:
        symbols_at = base
        strings_at = symbols_at + len(symbols)
        signature_at = strings_at + len(strings) + len(payload)
        total = base + sum(map(len, tail_parts))
        segment, layout, size = (0x19, "16sQQQQiiII", 72) if wide else (0x1, "16sIIIIiiII", 56)
        found = []
        if pagezero:
            zero = 0x100000000 if wide else 0x1000
            found.append(
                struct.pack(
                    order + "II" + layout, segment, size, b"__PAGEZERO", 0, zero, 0, 0, 0, 0, 0, 0
                )
            )
        found.append(
            struct.pack(
                order + "II" + layout,
                segment,
                size,
                b"__TEXT",
                0x1000,
                0x4000,
                0,
                total,
                5,
                5,
                0,
                0,
            )
        )
        found.append(
            struct.pack(order + "IIIIII", 0x2, 24, symbols_at, len(names), strings_at, len(strings))
        )
        library = text("/usr/lib/libSystem.B.dylib", 24)
        found.append(struct.pack(order + "IIIIII", 0xC, 24 + len(library), 24, 0, 0, 0) + library)
        for path in rpaths:
            value = text(path, 12)
            found.append(struct.pack(order + "III", 0x8000001C, 12 + len(value), 12) + value)
        if signed:
            found.append(struct.pack(order + "IIII", 0x1D, 16, signature_at, len(signature)))
        return found

    header_size = 32 if wide else 28
    size = sum(map(len, commands(0)))
    found = commands(header_size + size)
    flags = 0x85 | (0x200000 if pie else 0) | (0x20000 if stack_exec else 0)
    header = struct.pack(
        order + "IIIIIII",
        0xFEEDFACF if wide else 0xFEEDFACE,
        cpu if cpu is not None else (CPU_X86_64 if wide else CPU_X86),
        3,
        _MACHO_KINDS[kind],
        len(found),
        size,
        flags,
    )
    return header + (b"\x00" * 4 if wide else b"") + b"".join(found) + b"".join(tail_parts)


def fat(*slices: bytes, cpus: tuple[int, ...] = (CPU_X86_64, CPU_ARM64)) -> bytes:
    """A universal Mach-O file that holds the slices one after the other."""
    offset = 8 + 20 * len(slices)
    table, body = b"", b""
    for index, part in enumerate(slices):
        table += struct.pack(">IIIII", cpus[index % len(cpus)], 3, offset + len(body), len(part), 0)
        body += part
    return b"\xca\xfe\xba\xbe" + struct.pack(">I", len(slices)) + table + body


# --------------------------------------------------------------------------------------------- ZIP


def archive(
    members: dict[str, bytes] | list[tuple[str, bytes]],
    *,
    method: int = zipfile.ZIP_DEFLATED,
    declared: dict[str, int] | None = None,
) -> bytes:
    """A ZIP file of the members. declared gives a member a false inflated size in the directory."""
    buffer = io.BytesIO()
    pairs = list(members.items()) if isinstance(members, dict) else list(members)
    with zipfile.ZipFile(buffer, "w", method) as container:
        for name, content in pairs:
            entry = zipfile.ZipInfo(name)
            # zipfile takes these two from the machine it runs on; fixed, the bytes are the same everywhere.
            entry.create_system, entry.external_attr = 3, 0o600 << 16
            container.writestr(entry, content, method)
    data = bytearray(buffer.getvalue())
    place = -1
    for name, _content in pairs:
        place = data.index(b"PK\x01\x02", place + 1)
        if declared and name in declared:
            struct.pack_into("<I", data, place + 24, declared[name])
    return bytes(data)


def overstated(data: bytes) -> bytes:
    """The ZIP file whose last entry states a packed size as large as the whole file."""
    end = data.rindex(b"PK\x05\x06")
    place = data.rindex(b"PK\x01\x02", 0, end)
    return data[: place + 20] + struct.pack("<I", len(data)) + data[place + 24 :]


def restated(data: bytes) -> bytes:
    """The ZIP file with its last entry in the directory twice, so that two entries are the same bytes."""
    end = data.rindex(b"PK\x05\x06")
    count, size, start = struct.unpack_from("<HII", data, end + 10)
    entry = data[data.rindex(b"PK\x01\x02", start, end) : end]
    tail = bytearray(data[end:])
    struct.pack_into("<HHII", tail, 8, count + 1, count + 1, size + len(entry), start)
    return data[:end] + entry + bytes(tail)
