"""Feature: a damaged or hostile binary gets a plain refusal or an honest partial result, never a crash.

The files are the synthetic ones of tests/helpers/binaries.py, cut short and with their header fields
overwritten in a fixed order, so the same mutants are tried on every run.
"""

from __future__ import annotations

import json
import struct

import pytest

from helpers import binaries
from threatlint.binary_scan import elf, formats, macho, pe, scan
from threatlint.binary_scan.scan import BinaryError, scan_bytes

SAMPLES = {
    "elf64": binaries.elf(rpath="/tmp/lib", stripped=False, debug=True, imports=("gets", "strcpy")),
    "elf32": binaries.elf(32, relro="partial", runpath="$ORIGIN"),
    "elf big-endian": binaries.elf(order=">", kind="library"),
    "pe64": binaries.pe(
        pdb="C:\\build\\app.pdb", imports={"a.dll": ("gets", "WinExec"), "b.dll": ("f",)}
    ),
    "pe32": binaries.pe(32, dotnet=True),
    "macho64": binaries.macho(rpaths=("build/lib",)),
    "macho32": binaries.macho(32, order=">"),
    "universal": binaries.fat(binaries.macho(), binaries.macho(32)),
    "zip": binaries.archive(
        {"lib/a.so": binaries.elf(), "b.dll": binaries.pe(32), "notes.txt": b"notes"}
    ),
}
FIELDS = (b"\xff\xff\xff\xff", b"\x00\x00\x00\x00", b"\xff\xff\xff\x7f")
PLAIN_PE = binaries.pe(toolchain="other")  # the PE header right after the DOS header, at byte 64


def mutants(data: bytes):
    """The file cut at many lengths, then with single bytes and whole fields overwritten."""
    for length in [*range(0, min(len(data), 160)), *range(160, len(data), 23)]:
        yield data[:length]
    for offset in [*range(0, min(len(data), 96)), *range(96, len(data), 11)]:
        for value in (0x00, 0xFF):
            if data[offset] != value:
                yield data[:offset] + bytes([value]) + data[offset + 1 :]
    for offset in range(0, len(data) - 4, 4):
        for value in FIELDS:
            yield data[:offset] + value + data[offset + 4 :]
    for offset in range(0, len(data) - 8, 8):
        yield data[:offset] + b"\xff" * 8 + data[offset + 8 :]


@pytest.mark.parametrize("name", SAMPLES)
def test_given_a_cut_or_corrupted_binary_when_scanned_then_it_is_refused_or_reported_and_never_crashes(
    name, monkeypatch
):
    monkeypatch.setattr(
        scan, "_SLIPS", ()
    )  # the parsers hold their own bounds: nothing is caught for them
    refused = reported = 0
    for mutant in mutants(SAMPLES[name]):
        try:
            result = scan_bytes(mutant, "mutant")
        except BinaryError as refusal:
            refused += 1
            assert str(refusal).endswith(".") and len(str(refusal)) < 120
            continue
        reported += 1
        assert result["kind"] == "binary-scan" and json.dumps(result)
        assert (result["status"] == "partial") == bool(result["coverage"]["limitations"])
    assert refused and reported


def _fat(count: int) -> bytes:
    return b"\xca\xfe\xba\xbe" + struct.pack(">I", count)


@pytest.mark.parametrize(
    "data,kind",
    [
        (b"", "unknown"),
        (b"\x7fEL", "unknown"),
        (b"\x7fELF", "elf"),
        (b"MZ", "pe"),
        (b"\xcf\xfa\xed\xfe", "macho"),
        (b"\xfe\xed\xfa\xce", "macho"),
        (_fat(2), "macho-fat"),
        (_fat(0), "unknown"),
        (b"\xca\xfe\xba\xbe\x00\x00\x00\x34", "unknown"),  # a Java class file, version 52
        (b"\xca\xfe\xba\xbe", "unknown"),
        (b"PK\x03\x04", "zip"),
        (b"PK\x05\x06", "zip"),
        (b"#!/bin/sh\n", "unknown"),
        (b"\x1f\x8b\x08\x00", "unknown"),
    ],
)
def test_given_the_first_bytes_of_a_file_when_detected_then_its_kind_is_told(data, kind):
    assert formats.detect(data) == kind


@pytest.mark.parametrize(
    "parse,data,sentence",
    [
        (elf.parse, b"MZ" + bytes(80), "This file is not an ELF binary."),
        (elf.parse, b"\x7fELF\x03\x01" + bytes(80), "word size or byte order that does not exist"),
        (elf.parse, b"\x7fELF\x02\x01" + bytes(20), "cut short or damaged"),
        (pe.parse, b"\x7fELF" + bytes(80), "This file is not a PE binary."),
        (pe.parse, b"MZ" + bytes(80), "holds no PE header"),
        (pe.parse, PLAIN_PE[:90], "cut short or damaged"),
        (pe.parse, PLAIN_PE[:88] + b"\x00\x00" + PLAIN_PE[90:], "header kind that does not exist"),
        (macho.parse, b"MZ" + bytes(80), "This file is not a Mach-O binary."),
        (macho.parse, b"\xcf\xfa\xed\xfe" + bytes(8), "cut short or damaged"),
        (macho.slices, binaries.macho(), "This file is not a universal Mach-O binary."),
        (macho.slices, _fat(3), "holds no slice that can be read"),
    ],
)
def test_given_bytes_a_parser_cannot_read_when_parsed_then_it_raises_a_plain_binary_error(
    parse, data, sentence
):
    with pytest.raises(BinaryError, match=sentence):
        parse(data)


@pytest.mark.parametrize(
    "data,sentence",
    [
        (b"", "This file is empty."),
        (b"#!/bin/sh\necho\n", "This file is not an ELF, PE, Mach-O or ZIP-based binary."),
        (
            b"\xca\xfe\xba\xbe\x00\x00\x00\x34" + bytes(40),
            "This file is not an ELF, PE, Mach-O or ZIP-based binary.",
        ),
        (
            binaries.fat(b"not a slice" * 4),
            "This universal Mach-O file holds no slice that can be read.",
        ),
        (b"PK\x03\x04" + bytes(40), "This ZIP-based file is damaged and cannot be read."),
        ("text", "The binary must be given as bytes."),
    ],
)
def test_given_a_file_that_cannot_be_analysed_when_scanned_then_the_refusal_is_one_plain_sentence(
    data, sentence
):
    with pytest.raises(BinaryError) as refusal:
        scan_bytes(data, "sample")
    assert str(refusal.value) == sentence


def test_given_a_universal_file_with_one_damaged_slice_when_scanned_then_the_other_is_still_judged():
    whole = binaries.macho(pie=False)
    result = scan_bytes(binaries.fat(whole, b"\xcf\xfa\xed\xfe" + bytes(6), b"junk" * 8), "app")
    assert [item["ruleId"] for item in result["findings"]] == ["TL-BIN-MACHO-PIE"]
    assert result["status"] == "partial"
    assert result["coverage"]["limitations"] == [
        "app!arm64 is damaged and was not analysed.",
        "app!x86_64 is damaged and was not analysed.",
    ]


@pytest.mark.parametrize("bits", [32, 64])
def test_given_a_load_configuration_that_cannot_be_read_when_scanned_then_nothing_is_claimed_about_what_it_holds(
    bits,
):
    result = scan_bytes(binaries.pe(bits, load_config="lost"), "tool.exe")
    states = {row["id"]: row["state"] for row in result["hardening"]}
    assert states["TL-BIN-PE-GS"] == "unknown"
    assert states["TL-BIN-PE-SAFESEH"] == ("unknown" if bits == 32 else "not_applicable")
    assert not [item["ruleId"] for item in result["findings"]]
    assert result["coverage"]["limitations"] == [
        "A table of the PE file is cut short or damaged and was not read in full."
    ]
