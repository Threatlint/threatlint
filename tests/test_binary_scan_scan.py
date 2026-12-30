"""Feature: one binary, or the binaries in one ZIP-based container, become one bounded result envelope.

The envelope never holds a secret value or a character that hides or reorders text, every limit that cut the
analysis short is said in it, and no two findings share an id. The limits are lowered here instead of
building large files.
"""

from __future__ import annotations

import hashlib
import json
import re
import struct
import threading
import zipfile

import pytest

from helpers import binaries
from threatlint import __version__
from threatlint.binary_scan import archive, checks, limits, scan, strings
from threatlint.binary_scan.scan import (
    MAX_BINARY_BYTES,
    BinaryError,
    display_name,
    scan_bytes,
    scan_file,
)
from threatlint.security_scanner import normalize
from threatlint.security_scanner.snapshot import ScannerCancelled, ScannerError

# Made-up values, written in two parts so that no scanner reads this file as holding a secret.
AWS = "AKIA" + "TESTTESTTESTTEST"
GITHUB = "ghp_" + "test" * 9
PRIVATE_KEY = "-----BEGIN " + "PRIVATE KEY-----\n" + "test" * 12
PASSWORD = "test" + "PassWord91"
SECRETS = (AWS, GITHUB, "test" * 12, PASSWORD)
ADDRESS = f"ftp://testuser:{PASSWORD}@files.example/drop"
LOOT = "\x00".join(
    (AWS, GITHUB, PRIVATE_KEY, ADDRESS, f"http://testuser:{PASSWORD}@plain.example/a")
).encode()
UNSEEN = re.compile("[\x00-\x1f\x7f-\x9f\u061c\u200b-\u200f\u2028-\u202f\u2060-\u206f\ufeff]")
WEAK = {"nx": False, "canary": False, "relro": "none"}


def strings_of(value):
    if isinstance(value, dict):
        for key, item in value.items():
            yield key
            yield from strings_of(item)
    elif isinstance(value, list):
        for item in value:
            yield from strings_of(item)
    elif isinstance(value, str):
        yield value


def test_given_a_binary_when_scanned_then_the_envelope_has_exactly_the_agreed_shape():
    data = binaries.elf(**WEAK, payload=b"OpenSSL 1.0.2k  26 Jan 2017\x00")
    result = scan_bytes(data, "server")
    assert list(result) == [
        "schemaVersion",
        "kind",
        "status",
        "observedAt",
        "subject",
        "hardening",
        "components",
        "findings",
        "coverage",
        "summary",
        "engine",
    ]
    assert (result["schemaVersion"], result["kind"], result["status"]) == (
        1,
        "binary-scan",
        "completed",
    )
    assert re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", result["observedAt"])
    assert result["subject"] == {
        "name": "server",
        "sha256": hashlib.sha256(data).hexdigest(),
        "bytes": len(data),
        "format": "elf",
        "architecture": "x86_64",
        "bits": 64,
        "kind": "executable",
    }
    assert result["coverage"] == {
        "status": "complete",
        "members": {"listed": 0, "analysed": 0, "skipped": 0},
        "limits": {"maxBytes": 100 * 1024 * 1024, "maxMembers": 200, "maxFindings": 2000},
        "findingLimitReached": False,
        "limitations": [],
    }
    assert MAX_BINARY_BYTES == 100 * 1024 * 1024 and limits.MAX_FINDINGS == normalize.MAX_FINDINGS
    assert result["engine"] == {"id": "threatlint-binary", "version": __version__}
    assert all(
        list(row) == ["id", "check", "state", "detail", "path"] for row in result["hardening"]
    )
    assert result["components"] == [
        {"name": "OpenSSL", "version": "1.0.2k", "path": "server", "evidence": "OpenSSL 1.0.2k"}
    ]
    template = normalize.finding(source="s", category="c", rule="r", title="t", severity="LOW")
    severities = [item["severity"] for item in result["findings"]]
    assert severities == sorted(severities, key=normalize.SEVERITIES.index) and len(severities) == 4
    for item in result["findings"]:
        assert list(item) == list(template)
        assert (item["source"], item["category"], item["confidence"]) == (
            "threatlint-binary",
            "binary",
            "PATTERN_MATCH",
        )
        assert (item["path"], item["line"]) == ("server", 1) and item["ruleId"].startswith(
            "TL-BIN-"
        )
        assert item["cwe"] and item["impact"] and item["recommendation"] and item["snippet"]
    assert result["summary"] == {
        severity: severities.count(severity) for severity in normalize.SEVERITIES
    }
    assert json.loads(json.dumps(result)) == result


@pytest.mark.parametrize(
    "build",
    [
        lambda: binaries.elf(payload=LOOT, rpath=f"/opt/{AWS}"),
        lambda: binaries.pe(payload=LOOT, pdb=f"C:\\{GITHUB}\\app.pdb"),
        lambda: binaries.pe(32, payload=LOOT.decode().encode("utf-16-le")),
        lambda: binaries.macho(payload=LOOT, rpaths=(f"/opt/{AWS}",)),
        lambda: binaries.archive(
            {f"lib/{AWS}.so": binaries.elf(payload=LOOT, runpath=f"{GITHUB}")}
        ),
    ],
    ids=["elf", "pe", "pe with wide strings", "macho", "zip"],
)
def test_given_secrets_in_a_binary_when_scanned_then_they_are_reported_and_no_value_is_in_the_envelope(
    build,
):
    result = scan_bytes(build(), f"{AWS}.bin")
    text = json.dumps(result)
    for secret in SECRETS:
        assert secret not in text
    found = {item["ruleId"]: item for item in result["findings"] if item["category"] == "secrets"}
    assert set(found) == {
        "TL-BIN-SECRET-AWS",
        "TL-BIN-SECRET-GITHUB",
        "TL-BIN-SECRET-PRIVATE-KEY",
        "TL-BIN-URL-CREDENTIALS",
    }
    for item in found.values():
        assert item["severity"] == "HIGH" and item["snippet"] == "[secret redacted]"
        assert item["evidence"][0]["quote"] == "[secret redacted]"
        assert re.search(r"first at file offset 0x[0-9a-f]+", item["impact"])
        assert "The value is not shown." in item["impact"]
    assert "2 address(es)" in found["TL-BIN-URL-CREDENTIALS"]["impact"]
    assert "TL-BIN-HTTP-ENDPOINT" not in {item["ruleId"] for item in result["findings"]}
    assert result["subject"]["name"] == "(redacted).bin"


@pytest.mark.parametrize(
    "name,shown",
    [
        ("app.exe", "app.exe"),
        ("C:\\Users\\me\\My App (1).exe", "My App (1).exe"),
        ("../../etc/passwd", "passwd"),
        ("report\u202egnp.exe", "report_gnp.exe"),
        ("<img src=x>.dll", "_img src_x_.dll"),
        ("a\r\nb\x00c", "a__b_c"),
        ("n\u00e4me.so", "n_me.so"),
        ("x" * 300 + ".so", "x" * 200),
        # Words after the name of an authorization scheme read as its value, here and at every later
        # cleaning: what stands for them is no such value.
        ("Basic Calculator.exe", "Basic (redacted)"),
        ("", "binary"),
        ("dir/", "binary"),
        (None, "binary"),
    ],
)
def test_given_an_uploaded_name_when_shown_then_only_plain_characters_of_its_last_part_remain(
    name, shown
):
    assert display_name(name) == shown
    assert scan_bytes(binaries.macho(), name)["subject"]["name"] == shown


def test_given_member_names_that_hide_text_when_scanned_then_every_path_is_plain_bounded_and_unique():
    weak = binaries.elf(**WEAK)
    members = [
        ("lib/a\u202e.so", weak),
        ("lib/a\u2066.so", weak),
        ("lib/a\x07.so", weak),
        ("`# [x](y) <b>@all\n.so", weak),
        ("deep/" * 80 + "z.so", weak),
        (
            "universal",
            binaries.fat(
                binaries.macho(pie=False), binaries.macho(pie=False), cpus=(binaries.CPU_ARM64,)
            ),
        ),
    ]
    result = scan_bytes(binaries.archive(members), "bundle.zip")
    paths = {row["path"] for row in result["hardening"]}
    assert paths == {item["path"] for item in result["findings"]}
    assert {"bundle.zip!lib/a_.so", "bundle.zip!lib/a_.so#2", "bundle.zip!lib/a_.so#3"} <= paths
    assert {"bundle.zip!universal!arm64", "bundle.zip!universal!arm64#2"} <= paths
    assert "bundle.zip!`# [x](y) <b>@all_.so" in paths and len(paths) == 7
    assert max(map(len, paths)) == len("bundle.zip!") + 300
    assert not [text for text in strings_of(result) if UNSEEN.search(text)]
    identifiers = [item["id"] for item in result["findings"]]
    assert len(identifiers) == 5 * 3 + 2 == len(set(identifiers))
    assert len({item["fingerprint"] for item in result["findings"]}) == len(identifiers)
    assert result["coverage"]["members"] == {"listed": 6, "analysed": 6, "skipped": 0}
    assert result["status"] == "completed"


@pytest.mark.parametrize(
    "data",
    [
        binaries.elf(**WEAK, payload=b"OpenSSL 1.0.2k  26 Jan 2017\x00"),
        binaries.archive({"lib/a.so": binaries.elf(**WEAK), "lib/b.so": binaries.elf(**WEAK)}),
        binaries.fat(
            binaries.macho(pie=False), binaries.macho(pie=False), cpus=(binaries.CPU_ARM64,)
        ),
    ],
    ids=["one binary", "an archive", "slices"],
)
def test_given_the_same_bytes_under_another_name_when_scanned_then_the_findings_are_the_same_and_only_the_shown_path_differs(
    data,
):
    first, second = scan_bytes(data, "app.exe"), scan_bytes(data, "C:\\Downloads\\app (1).exe")
    marks = [(item["id"], item["fingerprint"]) for item in first["findings"]]
    assert marks == [(item["id"], item["fingerprint"]) for item in second["findings"]]
    assert marks and len(set(marks)) == len(marks)
    for item, again in zip(first["findings"], second["findings"], strict=True):
        inside = item["path"].removeprefix("app.exe").removeprefix("!")
        assert again["path"] == "app (1).exe" + item["path"].removeprefix("app.exe")
        assert again["evidence"][0]["path"] == again["path"]
        stable = "\0".join(
            (
                "threatlint-binary",
                item["ruleId"],
                inside,
                "1",
                (item["package"] or {}).get("name", ""),
            )
        )
        assert item["fingerprint"] == hashlib.sha256(stable.encode()).hexdigest()
        assert item["id"] == item["fingerprint"][:24]
    assert checks.inside("app.exe!lib/a.so#2", "app.exe") == "lib/a.so#2"
    assert (checks.inside("app.exe", "app.exe"), checks.inside("other", "app.exe")) == ("", "other")


# Text that a second cleaning used to change: a mark left for a control character completes a pattern,
# a cut completes one, and a character that a name may not hold becomes part of a token.
UNSTABLE = [
    'password="abcdefg\x01"',
    "x" * 279 + "-" + AWS + "tail",
    "x" * 779 + "-" + AWS + "tail",
    'xoxb-abc"defghijk',
    f"http://testuser:{PASSWORD}@plain.example/" + "a" * 900,
    # One value inside another: each round redacts the innermost one, and only then is the next a match.
    'passwd="' * 6 + "abcdefgh" + '"' * 6,
    'passwd="' * 40 + "abcdefgh" + '"' * 40,
    "token=[redacted]tail and Basic abcdefgh",
    "Token Generator12.apk",
    "plain words",
]


@pytest.mark.parametrize("text", UNSTABLE, ids=range(len(UNSTABLE)))
def test_given_text_that_was_cleaned_when_cleaned_again_then_nothing_changes(text):
    for limit in (None, limits.MAX_MEMBER_PATH, 4 * limits.MAX_DETAIL):
        cleaned = strings.clean(text, limit)
        assert strings.clean(cleaned, limit) == cleaned
        assert len(cleaned) <= limits.MAX_DETAIL and PASSWORD not in cleaned
        assert not re.search(r"\bAKIA[0-9A-Z]{16}\b", cleaned)
    assert display_name(display_name(text)) == display_name(text)
    assert strings.clean(display_name(text)) == display_name(text)


def test_given_a_text_that_no_round_of_cleaning_settles_when_cleaned_then_none_of_it_is_shown(
    monkeypatch,
):
    rounds = []
    monkeypatch.setattr(
        strings, "_shown", lambda text: rounds.append(text) or text[1:] + text[:1].swapcase()
    )
    assert strings.clean("aBcDe") == strings.REDACTED == "[redacted]"
    assert len(rounds) == len("aBcDe") + 1
    assert strings.clean("aBcDe", 4) == "[red"
    assert display_name("aBcDe") == "(redacted)"
    monkeypatch.undo()
    assert strings.clean(strings.REDACTED) == strings.REDACTED
    monkeypatch.setattr(strings, "clean", lambda text, _limit: text[1:] + text[:1])
    assert display_name("abc") == "binary"


def test_given_a_text_longer_than_any_the_scan_shows_when_cleaned_then_only_its_start_is_searched(
    monkeypatch,
):
    searched = []
    redacted = strings.redacted
    monkeypatch.setattr(
        strings, "redacted", lambda text: searched.append(len(text)) or redacted(text)
    )
    assert strings.clean("a" * 70_000, limits.MAX_MEMBER_PATH) == "a" * limits.MAX_MEMBER_PATH
    assert max(searched) == limits.MAX_TEXT_READ == 8 * limits.MAX_DETAIL


@pytest.mark.parametrize(
    "search, text, found",
    [
        (strings.http_endpoints, "http://same.example/a " * 5000, (1, ["http://same.example/a"])),
        (strings.components, "go1.21 " * 5000, [("Go runtime", "1.21", "go1.21")]),
    ],
    ids=["addresses", "components"],
)
def test_given_the_same_text_many_times_in_a_binary_when_searched_then_it_is_cleaned_once(
    search, text, found, monkeypatch
):
    cleaned = []
    clean = strings.clean
    monkeypatch.setattr(strings, "clean", lambda *given: cleaned.append(given) or clean(*given))
    assert search(strings.Text([(0, 1, text)], False)) == found
    assert len(cleaned) == 1


def test_given_more_different_addresses_than_are_read_when_searched_then_the_search_stops(
    monkeypatch,
):
    monkeypatch.setattr(limits, "MAX_ADDRESSES_READ", 7)
    cleaned = []
    clean = strings.clean
    monkeypatch.setattr(strings, "clean", lambda *given: cleaned.append(given) or clean(*given))
    # Different addresses that are the same once they are cut to the length that is shown.
    text = " ".join(f"http://host.example/{'a' * limits.MAX_ENDPOINT}{n}" for n in range(500))
    assert strings.http_endpoints(strings.Text([(0, 1, text)], False))[0] == 1
    assert len(cleaned) == 7


def test_given_sections_that_state_the_same_bytes_again_and_again_when_checked_for_packing_then_each_stretch_is_measured_once_up_to_a_total(
    monkeypatch,
):
    measured = []
    monkeypatch.setattr(strings, "entropy", lambda sample: measured.append(len(sample)) or 0.0)
    monkeypatch.setattr(limits, "MAX_ENTROPY_BYTES", 4096)
    monkeypatch.setattr(limits, "MAX_ENTROPY_SAMPLED", 3 * 4096)
    data = bytes(64 * 1024)
    same = checks.Assessment()
    assert checks._packed({"regions": [("section", 0, 1 << 30)] * 200}, data, "sample", same) == []
    assert (measured, same.limitations) == ([4096], [])
    measured.clear()
    shifted = checks.Assessment()
    regions = [("section", start, 8192) for start in range(200)]
    assert checks._packed({"regions": regions}, data, "sample", shifted) == []
    assert measured == [4096] * 3
    assert shifted.limitations == [
        "sample states more executable bytes than are measured for signs of packing; "
        "the rest was not measured."
    ]


def _bundle(count: int = 4, **switches) -> bytes:
    return binaries.archive({f"lib/{index}.so": binaries.elf(**switches) for index in range(count)})


NESTED = binaries.archive({"inner.so": binaries.elf()})
# (what is lowered or packed, limits to set, the archive, analysed, skipped, the limitation)
BOUNDS = [
    (
        "the member limit",
        {"MAX_MEMBERS": 2},
        _bundle(),
        2,
        2,
        "2 binary member(s) above the limit on members were not analysed.",
    ),
    (
        "the entry limit",
        {"MAX_ENTRIES": 3},
        _bundle(5),
        3,
        2,
        "2 entries above the limit on listed entries were not read.",
    ),
    (
        "the inflated-size limit",
        {"MAX_INFLATED_BYTES": len(binaries.elf()) + 1},
        _bundle(3),
        1,
        2,
        "2 member(s) were not analysed because the limit on inflated bytes was reached.",
    ),
    (
        "the member size limit",
        {"MAX_MEMBER_BYTES": len(binaries.elf())},
        binaries.archive({"small.so": binaries.elf(), "large.so": binaries.elf(payload=bytes(64))}),
        1,
        1,
        "1 member(s) are larger than the limit for one member and were not analysed.",
    ),
    (
        "a false stated size",
        {},
        binaries.archive(
            {"a.so": binaries.elf(), "bomb.so": binaries.elf()}, declared={"bomb.so": 0x7FFFFFFF}
        ),
        1,
        1,
        "1 member(s) are larger than the limit for one member and were not analysed.",
    ),
    (
        "the ratio guard",
        {"RATIO_FLOOR_BYTES": 1024, "MAX_RATIO": 5},
        binaries.archive({"a.so": binaries.elf(), "bomb.so": binaries.elf(payload=bytes(50_000))}),
        1,
        1,
        "1 member(s) state a size far above their packed size and were not inflated.",
    ),
    (
        "an archive inside the archive",
        {},
        binaries.archive({"a.so": binaries.elf(), "inner.jar": NESTED}),
        1,
        1,
        "1 archive(s) inside the archive were not opened.",
    ),
    (
        "a packing method that is not read",
        {},
        binaries.archive({"a.so": binaries.elf()}, method=zipfile.ZIP_BZIP2),
        0,
        1,
        "1 member(s) are encrypted, damaged or packed in a way that is not read.",
    ),
    (
        "a damaged member",
        {},
        binaries.archive({"a.so": binaries.elf(), "cut.so": binaries.elf()[:40]}),
        1,
        1,
        "bundle!cut.so is damaged and was not analysed.",
    ),
    (
        "the time for one scan",
        {"TIME_BUDGET_SECONDS": -1},
        _bundle(),
        0,
        4,
        "4 entries were not read because the time for one scan ran out.",
    ),
    (
        "an entry that states the bytes of another one again",
        {},
        binaries.restated(_bundle(2)),
        2,
        1,
        "1 entries share their bytes with another entry and were not read again.",
    ),
    (
        "an entry that states more packed bytes than the archive holds",
        {},
        binaries.overstated(_bundle(2)),
        1,
        1,
        "1 entries share their bytes with another entry and were not read again.",
    ),
]


@pytest.mark.parametrize(
    "lowered,data,analysed,skipped,limitation",
    [pytest.param(*row[1:], id=row[0]) for row in BOUNDS],
)
def test_given_an_archive_over_a_limit_when_scanned_then_the_rest_is_counted_and_the_result_is_partial(
    lowered, data, analysed, skipped, limitation, monkeypatch
):
    for name, value in lowered.items():
        monkeypatch.setattr(limits, name, value)
    result = scan_bytes(data, "bundle")
    members = result["coverage"]["members"]
    assert (members["analysed"], members["skipped"]) == (analysed, skipped)
    assert members["listed"] <= limits.MAX_ENTRIES
    assert result["coverage"]["limitations"] == [limitation]
    assert (result["status"], result["coverage"]["status"]) == ("partial", "partial")
    assert len({row["path"] for row in result["hardening"]}) == analysed


def test_given_an_archive_with_other_files_and_folders_when_every_binary_is_analysed_then_the_result_is_complete():
    data = binaries.archive(
        {
            "lib/": b"",
            "a.so": binaries.elf(),
            "notes.txt": b"notes",
            "A.class": b"\xca\xfe\xba\xbe\x00\x00\x00\x34",
            "empty.so": b"",
        }
    )
    result = scan_bytes(data, "bundle")
    assert result["coverage"]["members"] == {"listed": 4, "analysed": 1, "skipped": 0}
    assert result["coverage"]["limitations"] == []
    assert (result["status"], result["coverage"]["status"]) == ("completed", "complete")


def test_given_an_entry_named_like_a_folder_that_holds_a_binary_when_scanned_then_it_is_analysed_as_a_member():
    data = binaries.archive({"assets/payload.so/": binaries.elf(**WEAK), "a.so": binaries.elf()})
    result = scan_bytes(data, "bundle")
    assert result["coverage"]["members"] == {"listed": 2, "analysed": 2, "skipped": 0}
    assert {item["path"] for item in result["findings"]} == {"bundle!assets/payload.so/"}
    assert result["status"] == "completed"


@pytest.mark.parametrize("method", [zipfile.ZIP_BZIP2, zipfile.ZIP_LZMA], ids=["bzip2", "lzma"])
def test_given_a_member_packed_with_a_method_whose_reads_are_not_bounded_when_scanned_then_it_is_never_opened(
    method, monkeypatch
):
    packed = binaries.archive({"big.so": binaries.elf()}, method=method)
    stored = binaries.archive({"a.so": binaries.elf(**WEAK)}, method=zipfile.ZIP_STORED)
    opened = []
    open_entry = zipfile.ZipFile.open

    def recorded(self, entry, *args, **options):
        opened.append(entry.compress_type)
        return open_entry(self, entry, *args, **options)

    monkeypatch.setattr(zipfile.ZipFile, "open", recorded)
    assert scan_bytes(packed, "bundle")["coverage"]["members"]["skipped"] == 1
    assert scan_bytes(stored, "bundle")["coverage"]["members"]["analysed"] == 1
    assert set(opened) == {zipfile.ZIP_STORED}
    assert set(archive.METHODS) == {zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED}


def test_given_a_member_that_needs_more_memory_than_there_is_when_scanned_then_the_other_members_are_still_analysed(
    monkeypatch,
):
    read_part = archive.read_part

    def short_of_memory(container, entry, limit):
        if entry.filename == "large.so":
            raise MemoryError
        return read_part(container, entry, limit)

    monkeypatch.setattr(archive, "read_part", short_of_memory)
    data = binaries.archive({"large.so": binaries.elf(), "a.so": binaries.elf(**WEAK)})
    result = scan_bytes(data, "bundle")
    assert result["coverage"]["members"] == {"listed": 2, "analysed": 1, "skipped": 1}
    assert {item["path"] for item in result["findings"]} == {"bundle!a.so"}
    assert result["coverage"]["limitations"] == [
        "1 member(s) are encrypted, damaged or packed in a way that is not read."
    ]


def test_given_more_findings_than_the_limit_when_scanned_then_the_worst_are_kept_and_the_cut_is_said(
    monkeypatch,
):
    monkeypatch.setattr(limits, "MAX_FINDINGS", 5)
    result = scan_bytes(_bundle(3, **WEAK), "bundle")
    assert len(result["findings"]) == 5 and result["coverage"]["findingLimitReached"] is True
    assert [item["severity"] for item in result["findings"]] == ["HIGH"] * 3 + ["MEDIUM"] * 2
    assert result["coverage"]["limits"]["maxFindings"] == 5
    assert result["coverage"]["limitations"] == [
        "Finding budget reached; additional findings were omitted."
    ]
    assert result["status"] == "partial" and sum(result["summary"].values()) == 5


# (what is lowered, the limit, the file, the sentence in the limitations, the hardening rows it leaves unknown)
TABLES = [
    (
        "strings",
        "MAX_STRINGS",
        2,
        binaries.elf(payload=b"first string\x00second string\x00third string\x00"),
        "holds more strings than the limit",
        set(),
    ),
    (
        "string bytes",
        "MAX_STRING_BYTES",
        20,
        binaries.elf(),
        "holds more strings than the limit",
        set(),
    ),
    (
        "ELF symbols",
        "MAX_SYMBOLS",
        1,
        binaries.elf(canary=False),
        "symbol table of the ELF file",
        {"TL-BIN-ELF-CANARY"},
    ),
    (
        "ELF segments",
        "MAX_SEGMENTS",
        1,
        binaries.elf(nx=None),
        "program header table of the ELF file",
        {"TL-BIN-ELF-NX", "TL-BIN-ELF-RELRO", "TL-BIN-ELF-TEXTREL", "TL-BIN-ELF-RPATH"},
    ),
    (
        "PE imports",
        "MAX_IMPORTS",
        1,
        binaries.pe(imports={"a.dll": ("gets", "strcpy")}),
        "imports more functions than the limit",
        set(),
    ),
    (
        "Mach-O load commands",
        "MAX_LOAD_COMMANDS",
        2,
        binaries.macho(signed=False, canary=False),
        "more load commands than the limit",
        {"TL-BIN-MACHO-CANARY", "TL-BIN-MACHO-SIGNATURE"},
    ),
    (
        "Mach-O symbols",
        "MAX_SYMBOLS",
        1,
        binaries.macho(canary=False),
        "symbol table of the Mach-O file",
        {"TL-BIN-MACHO-CANARY"},
    ),
    (
        "universal slices",
        "MAX_FAT_SLICES",
        1,
        binaries.fat(binaries.macho(), binaries.macho()),
        "states more slices than were read",
        set(),
    ),
]


@pytest.mark.parametrize(
    "limit,value,data,sentence,unknown", [pytest.param(*row[1:], id=row[0]) for row in TABLES]
)
def test_given_a_table_over_its_limit_when_scanned_then_nothing_is_claimed_about_what_was_not_read(
    limit, value, data, sentence, unknown, monkeypatch
):
    monkeypatch.setattr(limits, limit, value)
    result = scan_bytes(data, "sample")
    assert any(sentence in note for note in result["coverage"]["limitations"])
    assert result["status"] == "partial"
    assert {row["id"] for row in result["hardening"] if row["state"] == "unknown"} == unknown
    assert not {item["ruleId"] for item in result["findings"]} & unknown


def test_given_a_file_over_a_size_or_entry_limit_when_scanned_then_it_is_refused(monkeypatch):
    monkeypatch.setattr(limits, "MAX_BINARY_BYTES", len(binaries.pe()) - 1)
    with pytest.raises(
        BinaryError, match=r"^This file is larger than 0 MB, the limit for one binary\.$"
    ):
        scan_bytes(binaries.pe(), "sample")
    monkeypatch.setattr(limits, "MAX_BINARY_BYTES", MAX_BINARY_BYTES)
    monkeypatch.setattr(limits, "MAX_DIRECTORY_ENTRIES", 3)
    with pytest.raises(
        BinaryError, match=r"^This archive holds too many entries to read safely\.$"
    ):
        scan_bytes(_bundle(), "sample")
    assert issubclass(BinaryError, ScannerError)


@pytest.mark.parametrize(
    "cancel", [threading.Event(), lambda: True], ids=["an event", "a function"]
)
@pytest.mark.parametrize(
    "data", [_bundle(), binaries.fat(binaries.macho(), binaries.macho())], ids=["zip", "universal"]
)
def test_given_a_cancelled_scan_when_the_next_part_starts_then_it_stops(cancel, data):
    if isinstance(cancel, threading.Event):
        cancel.set()
    with pytest.raises(ScannerCancelled):
        scan_bytes(data, "sample", cancel=cancel)
    assert scan_bytes(data, "sample", cancel=threading.Event())["kind"] == "binary-scan"


def test_given_a_universal_file_and_no_time_left_when_scanned_then_the_first_slice_is_still_judged(
    monkeypatch,
):
    monkeypatch.setattr(limits, "TIME_BUDGET_SECONDS", -1)
    result = scan_bytes(binaries.fat(binaries.macho(), binaries.macho(), binaries.macho()), "app")
    assert {row["path"] for row in result["hardening"]} == {"app!x86_64"}
    assert result["coverage"]["limitations"] == [
        "2 slice(s) of app were not analysed because the time for one scan ran out."
    ]


def test_given_slices_that_share_bytes_when_scanned_then_the_bytes_are_analysed_once_and_the_rest_is_a_limitation():
    part = binaries.macho()
    table = b"".join(struct.pack(">IIIII", 0x01000007, 3, 48, len(part), 0) for _ in range(2))
    result = scan_bytes(b"\xca\xfe\xba\xbe" + struct.pack(">I", 2) + table + part, "app")
    assert {row["path"] for row in result["hardening"]} == {"app!x86_64"}
    assert result["coverage"]["limitations"] == [
        "A slice of the universal Mach-O file overlaps another one and was not analysed."
    ]


def test_given_a_file_on_disk_when_scanned_then_it_is_read_within_the_limit_and_left_as_it_was(
    tmp_path, monkeypatch
):
    data = binaries.pe(32, aslr=False)
    path = tmp_path / "tool (1).exe"
    path.write_bytes(data)
    result = scan_file(path)
    assert result["subject"]["name"] == "tool (1).exe" and result["subject"]["bytes"] == len(data)
    assert [item["ruleId"] for item in result["findings"]] == ["TL-BIN-PE-ASLR"]
    assert path.read_bytes() == data and [entry.name for entry in tmp_path.iterdir()] == [path.name]
    opened = []
    monkeypatch.setattr(
        scan, "scan_bytes", lambda read, name, cancel=None: opened.append(len(read))
    )
    monkeypatch.setattr(limits, "MAX_BINARY_BYTES", 10)
    scan_file(str(path))
    assert opened == [11]
    refusals = {"This file cannot be read.", "Choose a file, not a folder or a device."}
    for unreadable in (tmp_path / "none.exe", tmp_path):
        with pytest.raises(BinaryError) as refusal:
            scan_file(unreadable)
        assert str(refusal.value) in refusals
