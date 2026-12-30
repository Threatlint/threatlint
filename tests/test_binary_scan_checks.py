"""Feature: the binary analysis reports exactly the hardening a compiled file lacks, and what its strings tell.

Every file is built in code by tests/helpers/binaries.py with one switch per property, so each row of a table
turns one thing off and names the finding and the hardening state that must follow. Nothing is run or loaded.
"""

from __future__ import annotations

import random
import re

import pytest

from helpers import binaries
from threatlint.binary_scan import checks, strings
from threatlint.binary_scan.scan import scan_bytes

PASS, FAIL, NA, UNKNOWN = "pass", "fail", "not_applicable", "unknown"
BUILDERS = {"elf": binaries.elf, "pe": binaries.pe, "macho": binaries.macho}


def _elf(rule: str) -> str:
    return f"TL-BIN-ELF-{rule}"


def _pe(rule: str) -> str:
    return f"TL-BIN-PE-{rule}"


def _macho(rule: str) -> str:
    return f"TL-BIN-MACHO-{rule}"


ELF_HARDENED = {
    _elf(rule): PASS
    for rule in ("NX", "PIE", "RELRO", "CANARY", "FORTIFY", "WX", "TEXTREL", "RPATH")
}
PE_HARDENED = {_pe(rule): PASS for rule in ("ASLR", "DEP", "CFG", "GS", "SIGNATURE", "WX")}
MACHO_HARDENED = {
    _macho(rule): PASS for rule in ("PIE", "STACK-EXEC", "CANARY", "SIGNATURE", "RPATH")
}

# (what is switched, builder switches, the findings: rule -> severity, the hardening states that differ)
ELF = [
    ("everything on", {}, {}, {}),
    ("an executable stack", {"nx": False}, {_elf("NX"): "HIGH"}, {_elf("NX"): FAIL}),
    ("no PT_GNU_STACK", {"nx": None}, {_elf("NX"): "MEDIUM"}, {_elf("NX"): FAIL}),
    ("a fixed load address", {"kind": "exec"}, {_elf("PIE"): "MEDIUM"}, {_elf("PIE"): FAIL}),
    ("partial RELRO", {"relro": "partial"}, {_elf("RELRO"): "LOW"}, {_elf("RELRO"): FAIL}),
    ("no RELRO", {"relro": "none"}, {_elf("RELRO"): "MEDIUM"}, {_elf("RELRO"): FAIL}),
    ("no stack protector", {"canary": False}, {_elf("CANARY"): "MEDIUM"}, {_elf("CANARY"): FAIL}),
    ("no fortified calls", {"fortify": False}, {_elf("FORTIFY"): "LOW"}, {_elf("FORTIFY"): FAIL}),
    ("a writable code segment", {"wx": True}, {_elf("WX"): "HIGH"}, {_elf("WX"): FAIL}),
    ("text relocations", {"textrel": True}, {_elf("TEXTREL"): "MEDIUM"}, {_elf("TEXTREL"): FAIL}),
    (
        "a world-writable rpath",
        {"rpath": "/usr/lib:/tmp/lib"},
        {_elf("RPATH"): "MEDIUM"},
        {_elf("RPATH"): FAIL},
    ),
    ("a relative runpath", {"runpath": "lib"}, {_elf("RPATH"): "MEDIUM"}, {_elf("RPATH"): FAIL}),
    ("an empty rpath", {"rpath": ""}, {_elf("RPATH"): "MEDIUM"}, {_elf("RPATH"): FAIL}),
    ("a run path next to the program", {"runpath": "$ORIGIN/../lib:/opt/app/lib"}, {}, {}),
    ("a symbol table", {"stripped": False}, {_elf("SYMBOLS"): "INFO"}, {}),
    ("debug sections", {"debug": True}, {_elf("SYMBOLS"): "INFO"}, {}),
    ("a shared library", {"kind": "library"}, {}, {_elf("PIE"): NA}),
    ("an object file", {"kind": "object"}, {}, dict.fromkeys(ELF_HARDENED, NA)),
    (
        "a statically linked program",
        {"dynamic": False, "kind": "exec"},
        {_elf("PIE"): "MEDIUM"},
        {
            _elf("PIE"): FAIL,
            _elf("RELRO"): NA,
            _elf("TEXTREL"): NA,
            _elf("RPATH"): NA,
            _elf("CANARY"): UNKNOWN,
            _elf("FORTIFY"): NA,
        },
    ),
    (
        "a statically linked program that holds the stack check of its C library",
        {"dynamic": False, "kind": "exec", "defined": ("__stack_chk_fail",)},
        {_elf("PIE"): "MEDIUM", _elf("SYMBOLS"): "INFO"},
        {
            _elf("PIE"): FAIL,
            _elf("RELRO"): NA,
            _elf("TEXTREL"): NA,
            _elf("RPATH"): NA,
            _elf("CANARY"): UNKNOWN,
            _elf("FORTIFY"): NA,
        },
    ),
    (
        "a stack check of its own in a program that loads its libraries",
        {"canary": False, "defined": ("__stack_chk_fail_local",)},
        {_elf("SYMBOLS"): "INFO"},
        {},
    ),
    ("the other byte order", {"order": ">", "machine": 20}, {}, {}),
    (
        "risky imports",
        {"imports": ("gets", "strcpy", "__isoc99_scanf", "system", "execve")},
        {
            "TL-BIN-IMPORT-GETS": "HIGH",
            "TL-BIN-IMPORT-UNBOUNDED-COPY": "MEDIUM",
            "TL-BIN-IMPORT-COMMAND": "LOW",
        },
        {},
    ),
]
PE = [
    ("everything on", {}, {}, {}),
    ("no ASLR", {"aslr": False}, {_pe("ASLR"): "MEDIUM"}, {_pe("ASLR"): FAIL}),
    (
        "stripped relocations",
        {"relocs_stripped": True},
        {_pe("ASLR"): "MEDIUM"},
        {_pe("ASLR"): FAIL},
    ),
    ("no DEP", {"dep": False}, {_pe("DEP"): "MEDIUM"}, {_pe("DEP"): FAIL}),
    ("no Control Flow Guard", {"cfg": False}, {_pe("CFG"): "LOW"}, {_pe("CFG"): FAIL}),
    ("no stack cookie", {"gs": False}, {_pe("GS"): "MEDIUM"}, {_pe("GS"): FAIL}),
    ("no signature", {"signed": False}, {_pe("SIGNATURE"): "LOW"}, {_pe("SIGNATURE"): FAIL}),
    ("a writable code section", {"wx": True}, {_pe("WX"): "HIGH"}, {_pe("WX"): FAIL}),
    ("a debug file path", {"pdb": "C:\\build\\app.pdb"}, {_pe("PDB-PATH"): "INFO"}, {}),
    ("a library", {"dll": True}, {}, {}),
    ("another toolchain with every protection", {"toolchain": "other"}, {}, {}),
    (
        "the Visual C++ runtime and no linker record",
        {"toolchain": "other", "gs": False, "imports": {"VCRUNTIME140.dll": ("memcpy",)}},
        {_pe("GS"): "MEDIUM"},
        {_pe("GS"): FAIL},
    ),
    (
        "a library without code",
        {"dll": True, "executable": False, "cfg": False, "gs": False, "safeseh": False},
        {},
        {_pe("CFG"): NA, _pe("GS"): NA, _pe("SAFESEH"): NA},
    ),
    (
        "a .NET assembly without native mitigations",
        {"dotnet": True, "cfg": False, "gs": False, "safeseh": False, "high_entropy": False},
        {_pe("DOTNET"): "INFO"},
        {
            _pe("CFG"): NA,
            _pe("GS"): NA,
            _pe("SAFESEH"): NA,
            _pe("HIGH-ENTROPY-VA"): NA,
        },
    ),
    (
        "risky imports",
        {
            "imports": {
                "msvcrt.dll": ("gets", "strcpy"),
                "SHELL32.dll": ("ShellExecuteW", "WinExec"),
            }
        },
        {
            "TL-BIN-IMPORT-GETS": "HIGH",
            "TL-BIN-IMPORT-UNBOUNDED-COPY": "MEDIUM",
            "TL-BIN-IMPORT-COMMAND": "LOW",
        },
        {},
    ),
]
# What only one word size has. The last field is the word size.
PE_BY_SIZE = [
    (
        "low-entropy ASLR",
        {"high_entropy": False},
        {_pe("HIGH-ENTROPY-VA"): "LOW"},
        {_pe("HIGH-ENTROPY-VA"): FAIL},
        64,
    ),
    (
        "no safe handlers",
        {"safeseh": False},
        {_pe("SAFESEH"): "MEDIUM"},
        {_pe("SAFESEH"): FAIL},
        32,
    ),
    ("no handlers at all", {"safeseh": False, "no_seh": True}, {}, {_pe("SAFESEH"): NA}, 32),
    (
        "no load configuration",
        {"load_config": False},
        {_pe("GS"): "MEDIUM", _pe("SAFESEH"): "MEDIUM"},
        {_pe("GS"): FAIL, _pe("SAFESEH"): FAIL},
        32,
    ),
    # Go, Rust for the GNU target and MinGW write none of the protections of the Microsoft toolchain,
    # and the C runtime of Windows itself (msvcrt.dll) is no sign of that toolchain.
    *(
        (
            "another toolchain without the Microsoft protections",
            {
                "toolchain": "other",
                "cfg": False,
                "gs": False,
                "safeseh": False,
                "load_config": False,
                "imports": {"msvcrt.dll": ("malloc",)},
            },
            {},
            {_pe("CFG"): UNKNOWN, _pe("GS"): UNKNOWN} | by_size,
            bits,
        )
        for bits, by_size in ((32, {_pe("SAFESEH"): UNKNOWN}), (64, {}))
    ),
]
MACHO = [
    ("everything on", {}, {}, {}),
    ("a fixed load address", {"pie": False}, {_macho("PIE"): "MEDIUM"}, {_macho("PIE"): FAIL}),
    (
        "an executable stack",
        {"stack_exec": True},
        {_macho("STACK-EXEC"): "HIGH"},
        {_macho("STACK-EXEC"): FAIL},
    ),
    (
        "no stack protector",
        {"canary": False},
        {_macho("CANARY"): "MEDIUM"},
        {_macho("CANARY"): FAIL},
    ),
    ("no signature", {"signed": False}, {_macho("SIGNATURE"): "LOW"}, {_macho("SIGNATURE"): FAIL}),
    (
        "a relative run path",
        {"rpaths": ("@loader_path/../Frameworks", "build/lib")},
        {_macho("RPATH"): "MEDIUM"},
        {_macho("RPATH"): FAIL},
    ),
    (
        "run paths next to the program",
        {"rpaths": ("@executable_path/../Frameworks", "/usr/lib/swift")},
        {},
        {},
    ),
    (
        "a library",
        {"kind": "library", "pie": False},
        {},
        {_macho("PIE"): NA, _macho("PAGEZERO"): NA},
    ),
    ("the other byte order", {"order": ">"}, {}, {}),
    (
        "risky imports",
        {"imports": ("_gets", "_sprintf", "_popen")},
        {
            "TL-BIN-IMPORT-GETS": "HIGH",
            "TL-BIN-IMPORT-UNBOUNDED-COPY": "MEDIUM",
            "TL-BIN-IMPORT-COMMAND": "LOW",
        },
        {},
    ),
]
MACHO_BY_SIZE = [
    (
        "no __PAGEZERO",
        {"pagezero": False},
        {_macho("PAGEZERO"): "INFO"},
        {_macho("PAGEZERO"): FAIL},
        64,
    ),
]


def _baseline(kind: str, bits: int) -> dict:
    if kind == "elf":
        return dict(ELF_HARDENED)
    if kind == "pe":
        by_size = {
            _pe("HIGH-ENTROPY-VA"): PASS if bits == 64 else NA,
            _pe("SAFESEH"): NA if bits == 64 else PASS,
        }
        return PE_HARDENED | by_size
    return MACHO_HARDENED | {_macho("PAGEZERO"): PASS if bits == 64 else NA}


def _cases():
    for kind, table, by_size in (
        ("elf", ELF, []),
        ("pe", PE, PE_BY_SIZE),
        ("macho", MACHO, MACHO_BY_SIZE),
    ):
        rows = [(*row, bits) for row in table for bits in (32, 64)] + by_size
        for label, switches, findings, states, bits in rows:
            yield pytest.param(kind, bits, switches, findings, states, id=f"{kind}{bits} {label}")


@pytest.mark.parametrize("kind,bits,switches,findings,states", _cases())
def test_given_a_binary_built_with_one_property_off_when_scanned_then_exactly_that_is_reported(
    kind, bits, switches, findings, states
):
    result = scan_bytes(BUILDERS[kind](bits, **switches), "sample")
    assert {item["ruleId"]: item["severity"] for item in result["findings"]} == findings
    assert {row["id"]: row["state"] for row in result["hardening"]} == _baseline(
        kind, bits
    ) | states
    assert result["subject"]["format"] == kind and result["subject"]["bits"] == bits
    assert result["status"] == "completed" and result["coverage"]["limitations"] == []


@pytest.mark.parametrize(
    "data,expected",
    [
        (binaries.elf(), ("x86_64", 64, "executable")),
        (binaries.elf(32, kind="library"), ("x86", 32, "shared-library")),
        (binaries.elf(kind="object", machine=183), ("aarch64", 64, "object")),
        (binaries.pe(32), ("x86", 32, "executable")),
        (binaries.pe(dll=True), ("x86_64", 64, "shared-library")),
        (binaries.macho(cpu=binaries.CPU_ARM64), ("arm64", 64, "executable")),
        (binaries.macho(32, kind="library"), ("x86", 32, "shared-library")),
        (binaries.fat(binaries.macho(), binaries.macho(32)), ("x86_64,x86", 0, "executable")),
        (binaries.archive({"a.so": binaries.elf()}), ("", 0, "archive")),
    ],
)
def test_given_a_binary_when_scanned_then_the_subject_states_its_architecture_size_and_kind(
    data, expected
):
    subject = scan_bytes(data, "sample")["subject"]
    assert (subject["architecture"], subject["bits"], subject["kind"]) == expected


def test_given_a_universal_file_when_scanned_then_each_slice_is_judged_under_its_own_path():
    result = scan_bytes(
        binaries.fat(
            binaries.macho(pie=False), binaries.macho(cpu=binaries.CPU_ARM64, signed=False)
        ),
        "app",
    )
    assert result["subject"]["format"] == "macho-fat"
    assert {(item["ruleId"], item["path"]) for item in result["findings"]} == {
        ("TL-BIN-MACHO-PIE", "app!x86_64"),
        ("TL-BIN-MACHO-SIGNATURE", "app!arm64"),
    }
    assert {row["path"] for row in result["hardening"]} == {"app!x86_64", "app!arm64"}


OLD_OPENSSL = b"OpenSSL 1.0.2k  26 Jan 2017\x00"
OLD_ZLIB = b" deflate 1.2.11 Copyright 1995-2017 Jean-loup Gailly and Mark Adler \x00"
# (what the strings hold, payload, the findings: rule -> severity, the components: name -> version)
STRINGS = [
    ("weak ciphers", b"EVP_md5\x00RC4_set_key\x00_CC_SHA1\x00", {"TL-BIN-WEAK-CRYPTO": "LOW"}, {}),
    ("an old OpenSSL", OLD_OPENSSL, {"TL-BIN-EOL-OPENSSL": "MEDIUM"}, {"OpenSSL": "1.0.2k"}),
    ("a supported OpenSSL", b"OpenSSL 3.0.13 30 Jan 2024\x00", {}, {"OpenSSL": "3.0.13"}),
    ("an old zlib", OLD_ZLIB, {"TL-BIN-EOL-ZLIB": "MEDIUM"}, {"zlib": "1.2.11"}),
    ("a fixed zlib", b" inflate 1.3.1 Copyright 1995-2024 Mark Adler \x00", {}, {"zlib": "1.3.1"}),
    (
        "a zlib with a version of two parts",
        b" deflate 1.3 Copyright 1995-2023 Jean-loup Gailly and Mark Adler \x00",
        {},
        {"zlib": "1.3"},
    ),
    (
        "an old OpenSSL built for FIPS",
        b"OpenSSL 1.0.2k-fips  26 Jan 2017\x00",
        {"TL-BIN-EOL-OPENSSL": "MEDIUM"},
        {"OpenSSL": "1.0.2k"},
    ),
    (
        "libraries that state an OpenSSL version they are compatible with, and a version that is only named",
        b"OpenSSL 1.1.1 (compatible; BoringSSL)\x00OpenSSL 1.1.1 (compatible; AWS-LC 1.30.0)\x00"
        b"requires OpenSSL 1.1.0 or later\x00built against OpenSSL 1.0.2k\x00",
        {},
        {},
    ),
    (
        "other components, which are listed and not judged",
        b"libcurl/7.19.0\x00BusyBox v1.20.0\x00 go1.4.2\x00SQLite version 3.8.1\x00libpng version 1.2.5\x00",
        {},
        {
            "libcurl": "7.19.0",
            "BusyBox": "1.20.0",
            "Go runtime": "1.4.2",
            "SQLite": "3.8.1",
            "libpng": "1.2.5",
        },
    ),
    (
        "plain addresses",
        b"http://updates.example/feed?session=1\x00http://www.w3.org/2000/svg\x00",
        {"TL-BIN-HTTP-ENDPOINT": "INFO"},
        {},
    ),
    ("words that only look like components", b"OpenSSLish 1.0.2\x00cargo1.2\x00", {}, {}),
]


@pytest.mark.parametrize("kind", BUILDERS)
@pytest.mark.parametrize(
    "payload,findings,components", [pytest.param(*row[1:], id=row[0]) for row in STRINGS]
)
def test_given_strings_in_a_binary_when_scanned_then_they_are_reported_for_every_format(
    kind, payload, findings, components
):
    result = scan_bytes(BUILDERS[kind](payload=payload), "sample")
    assert {item["ruleId"]: item["severity"] for item in result["findings"]} == findings
    assert {item["name"]: item["version"] for item in result["components"]} == components
    assert all(item["path"] == "sample" and item["evidence"] for item in result["components"])


def test_given_an_old_zlib_and_plain_addresses_when_scanned_then_the_evidence_names_them_and_no_more():
    payload = OLD_ZLIB + OLD_OPENSSL + b"OpenSSL 1.1.1w  11 Sep 2023\x00"
    payload += b"".join(b"http://host%d.example/a?token=1\x00" % index for index in range(30))
    findings = {
        item["ruleId"]: item
        for item in scan_bytes(binaries.elf(payload=payload), "sample")["findings"]
    }
    zlib = findings["TL-BIN-EOL-ZLIB"]
    assert zlib["references"] == ["https://nvd.nist.gov/vuln/detail/CVE-2018-25032"]
    assert zlib["package"] == {"name": "zlib", "version": "1.2.11", "fixedVersion": "1.2.12"}
    openssl = findings["TL-BIN-EOL-OPENSSL"]
    assert (
        openssl["snippet"] == "OpenSSL 1.0.2k, 1.1.1w" and openssl["package"]["version"] == "1.0.2k"
    )
    listed = findings["TL-BIN-HTTP-ENDPOINT"]["snippet"].split(" ")
    assert len(listed) == 20 and listed[0] == "http://host0.example/a"
    assert "30 different" in findings["TL-BIN-HTTP-ENDPOINT"]["impact"]


@pytest.mark.parametrize("kind", BUILDERS)
@pytest.mark.parametrize(
    "payload,reason",
    [(b"UPX!" + bytes(64), "UPX markers"), (random.Random(7).randbytes(32768), "entropy 7.")],
    ids=["a packer marker", "code that looks random"],
)
def test_given_a_packed_binary_when_scanned_then_the_result_says_static_results_are_incomplete(
    kind, payload, reason
):
    result = scan_bytes(BUILDERS[kind](payload=payload), "sample")
    packed = [item for item in result["findings"] if item["ruleId"] == "TL-BIN-PACKED"]
    assert len(packed) == 1 and packed[0]["severity"] == "LOW" and reason in packed[0]["snippet"]
    assert "static results are incomplete" in packed[0]["impact"]
    assert result["status"] == "partial" and result["coverage"]["status"] == "partial"
    assert result["coverage"]["limitations"] == [
        "sample looks packed or encrypted; static results for it are incomplete."
    ]


def test_given_the_rules_when_read_then_each_has_what_a_finding_needs():
    for identifier, rule in checks.RULES.items():
        assert identifier == rule.id and identifier.startswith("TL-BIN-")
        assert rule.severity in ("HIGH", "MEDIUM", "LOW", "INFO")
        assert rule.title and rule.impact.endswith(".") and rule.recommendation.endswith(".")
        assert rule.cwe == "" or rule.cwe.startswith("CWE-")
        assert checks.confidence(identifier) == rule.confidence
    # A sentence of ours holds nothing that cleaning, here or in the Workbench (redactText in
    # web/lib/scan-import/redaction.cjs), takes for the value of a name such as "secret".
    named = re.compile(
        r"\b(?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|client[_-]?secret|auth)"
        r"\"?\s*[:=]\s*\"?[^\s\"'&<,;]{3,}",
        re.IGNORECASE,
    )
    secrets = [
        checks._secret_rule(name.replace("TL-", "TL-BIN-", 1)) for name in checks._SECRET_NAMES
    ]
    for rule in (*checks.RULES.values(), *secrets, checks._secret_rule("TL-BIN-SECRET-NEW")):
        for sentence in (rule.title, rule.impact, rule.recommendation):
            assert strings.clean(sentence) == sentence and not named.search(sentence)


def test_given_the_rules_when_read_then_only_a_conclusion_from_strings_or_absent_symbols_is_less_than_confirmed():
    """A report states how sure a finding is in the words its reader knows. What a header or a table
    of the file states is a fact; what the strings hold, or that a symbol is absent, is a conclusion."""
    concluded = {
        identifier for identifier, rule in checks.RULES.items() if rule.confidence == "PLAUSIBLE"
    }
    assert concluded == {
        "TL-BIN-ELF-CANARY",
        "TL-BIN-ELF-FORTIFY",
        "TL-BIN-MACHO-CANARY",
        "TL-BIN-WEAK-CRYPTO",
        "TL-BIN-URL-CREDENTIALS",
        "TL-BIN-HTTP-ENDPOINT",
        "TL-BIN-PACKED",
        "TL-BIN-EOL-OPENSSL",
        "TL-BIN-EOL-ZLIB",
    }
    assert {checks.RULES[rule].confidence for rule in set(checks.RULES) - concluded} == {
        "CONFIRMED"
    }
    assert checks._secret_rule("TL-BIN-SECRET-AWS").confidence == "PLAUSIBLE"
    assert [checks.confidence(rule) for rule in ("TL-BIN-SECRET-AWS", "TL-BIN-NOT-OURS")] == [
        "PLAUSIBLE"
    ] * 2


@pytest.mark.parametrize(
    "data, rule, quoted",
    [
        (
            binaries.pe(pdb="C:\\Users\\testdev\\src\\app.pdb"),
            "TL-BIN-PE-PDB-PATH",
            "C:\\Users\\testdev\\src\\app.pdb",
        ),
        (
            binaries.macho(rpaths=("/Users/testdev/build/lib",)),
            "TL-BIN-MACHO-RPATH",
            "/Users/testdev/build/lib",
        ),
    ],
    ids=["a debug file path", "a run path"],
)
def test_given_a_path_of_the_build_machine_when_reported_then_the_finding_says_it_can_name_a_developer_and_quotes_it(
    data, rule, quoted
):
    [item] = [item for item in scan_bytes(data, "sample")["findings"] if item["ruleId"] == rule]
    assert "can name the account of the developer who built the file" in item["impact"]
    assert quoted in item["snippet"]
