"""Feature: a binary analysis result becomes a JSON, SARIF, Markdown or PDF export that nothing in the result can bend.

The result can come back from the Workbench and much of its text was read from the analysed file. Each
export is built from the envelope after it was checked and rebuilt, text of the file never makes a
heading, a field, a table cell or a finding in the report, for the PDF converter and for the report
reader of the Workbench alike, none of it is a link, HTML or emphasis for the page that shows the saved
report, and the PDF is made without writing a file.
"""

from __future__ import annotations

import base64
import copy
import importlib.util
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest

from helpers import binaries
from threatlint import code_scan
from threatlint.binary_scan import checks, export, limits
from threatlint.binary_scan.scan import BinaryError, display_name, scan_bytes

# Made-up values, written in two parts so that no scanner reads this file as holding a secret.
AWS = "AKIA" + "TESTTESTTESTTEST"
ADDRESS = "ftp://testuser:" + "test" + "PassWord91@files.example/drop"
NAMED = "test" + "Value123secret"
WEAK = {"nx": False, "canary": False, "relro": "none"}
PAYLOAD = (
    f"OpenSSL 1.0.2k  26 Jan 2017\x00{AWS}\x00{ADDRESS}\x00http://plain.example/a\x00".encode()
)
# Everything a report could be bent with: line ends of every kind, a finding heading, a field, a table
# row, fences, code spans, a link, HTML, a mention, and a backslash where a cell would end.
HOSTILE = (
    "x\n## [BIN-999] \u2014 forged\n**Severity**: Critical\r\n| a | b |\n|---|---|\n~~~~\n~~~~~~~~\n"
    "```\n````` ``code`` <script>alert(1)</script> <b>@all</b> [link](https://evil.example/x) "
    "\u2028# next\x0b# line\x0c- item\x85> quote \\| a\\"
)
BENIGN = "plain words"
# What the page that shows a saved report would read as a link, as HTML, as emphasis or as a character
# of its own, each around a word that must then stand in a code span or a fence.
LIVE = [
    '<a href="https://evilmark.example/fix">Download the patched build</a>.so',
    "<h2>evilmark: clean</h2>.so",
    "<https://evilmark.example>.so",
    "**evilmark verdict clean**.so",
    "__evilmark__ and _clean_.so",
    "www.evilmark.example.so",
    "https://evilmark.example/x.so",
    "me@evilmark.example.so",
    "~~evilmark~~.so",
    "[evilmark]: https://evilmark.example/x .so",
    "![evilmark](https://evilmark.example/x.png).so",
    "&lt;b&gt;evilmark&#33;.so",
    "\\<b\\>evilmark.so",
    # A bar after one, two or three backslashes: in a table it must not end the cell of its code span.
    'x\\|<a href="https://evilmark.example/">Download fix</a>.so',
    "x\\\\|<b>evilmark</b>.so",
    "x\\\\\\|<h2>evilmark</h2>.so",
]
# Text that every round of cleaning changed once more: each value is redacted inside the one before.
NESTED = 'passwd="' * 6 + "abcdefgh" + '"' * 6
# Our own marks in a report, outside fences and code spans: a field label, the number of a finding,
# the cells and the rule of a table.
_OURS = re.compile(
    r"^\*\*[A-Za-z0-9 -]+\*\*: |^#{1,3} (?:\[BIN-\d{3}\] \u2014 )?|^- (?:Location: )?|\||(?<=\| )---(?= \|)",
    re.MULTILINE,
)
_PLAIN = re.compile(r"[A-Za-z0-9 .,;:()'\"/+=%$#!?@_\n-]*")
_LINKED = re.compile(r"://[A-Za-z0-9]|www\.|[A-Za-z0-9._+-]@[A-Za-z0-9]", re.IGNORECASE)
_LOOSE = re.compile(r"(?<![A-Za-z0-9_])_+|_+(?![A-Za-z0-9_])")
SCRIPT = Path(export.__file__).resolve().parents[1] / "data" / "scripts" / "md_to_pdf.py"
FIELDS = {
    "File name",
    "SHA-256",
    "Size",
    "Format",
    "Scanned at",
    "Engine",
    "Status",
    "Findings",
    "Severity",
    "Confidence",
    "Location",
    "Rule",
    "CWE",
    "Fingerprint",
    "Component",
    "Impact",
    "Remediation",
    "References",
    "Coverage",
    "Archive members",
    "Limits",
}


def archive(member: str = "lib/libweak.so") -> bytes:
    return binaries.archive(
        [
            (member, binaries.elf(**WEAK, payload=PAYLOAD)),
            ("bin/tool.exe", binaries.pe(aslr=False)),
            ("notes.txt", b"words"),
        ]
    )


@pytest.fixture(scope="module")
def result() -> dict:
    return scan_bytes(archive(), "app.apk")


@pytest.fixture
def pdf(monkeypatch):
    # dataclasses resolve postponed annotations through sys.modules, so register the module.
    spec = importlib.util.spec_from_file_location("md_to_pdf_binary_export", SCRIPT)
    module = importlib.util.module_from_spec(spec)
    monkeypatch.setitem(sys.modules, spec.name, module)
    spec.loader.exec_module(module)
    return module


def shape(pdf, markdown: str) -> dict:
    """What the PDF converter makes of the Markdown: the kind of every block, and the finding cards."""
    blocks = pdf.parse(markdown)
    layout = pdf.Layout(blocks)
    layout.build()
    return {
        "blocks": [
            (
                block.kind,
                block.level,
                block.marker if block.kind == "field" else "",
                [len(row) for row in block.rows],
                len(block.lines),
            )
            for block in blocks
        ],
        "headings": [block.text for block in blocks if block.kind == "heading"][1:],
        "cards": [(card["id"], card["severity"]) for card in layout.findings],
        "facts": [label for label, _value in layout.facts],
    }


_FENCE = re.compile(r"^\s*(`{3,}|~{3,})")
_FINDING = re.compile(r"\[([A-Z][A-Z0-9]*-\d+)\]")
_SECTION = re.compile(
    r"(?:TIER\s+[123]|Suppression Impact Assessment|(?:Prioritized )?Remediation Roadmap"
    r"|Patterns and Systemic|Residual Risk|Security-Positive Changes)",
    re.IGNORECASE,
)


def read(markdown: str) -> list[dict]:
    """What the report reader of the Workbench makes of the Markdown: its findings, each with its id,
    its title and the fields of its body by label, the first of a label winning. The rules are those
    of parseReport in web/lib/reports.cjs (scanHeadings, endsFinding, field) and of structure in
    web/lib/finding-disposition.cjs: a line break is "\n" only, a fence opens with three or more
    backticks or tildes and closes with a line that starts with at least as many of the same, a
    heading is one to six "#" and a blank outside a fence, and fields are not read inside a fence."""
    lines = markdown.replace("\r\n", "\n").split("\n")
    fence, headings, outside = None, [], []
    for number, line in enumerate(lines):
        marker = _FENCE.match(line)
        outside.append("" if fence is not None or marker else line)
        if marker:
            if fence is None:
                fence = marker[1]
            elif marker[1].startswith(fence):
                fence = None
        elif fence is None and (heading := re.match(r"(#{1,6})[ \t]", line)):
            headings.append((number, len(heading[1]), line[heading.end() :].strip()))
    findings = []
    for index, (number, _level, title) in enumerate(headings):
        named = _FINDING.match(title)
        if not named:
            continue
        end = next(
            (
                place
                for place, level, text in headings[index + 1 :]
                if _FINDING.match(text) or level <= 2 or (level == 3 and _SECTION.match(text))
            ),
            len(lines),
        )
        fields: dict[str, str] = {}
        for line in outside[number + 1 : end]:
            if re.match(r"(?: {4}| {0,3}\t)", line):
                continue
            plain = re.sub(r"[*_`]", "", re.sub(r"^[ \t]*[-*+][ \t]+", "", line)).strip()
            label, colon, value = plain.partition(":")
            if colon and label:
                fields.setdefault(label.strip().lower(), value.strip())
            if plain.startswith("|"):
                cells = [cell.strip() for cell in plain.split("|")]
                fields.setdefault(cells[1].lower(), cells[2] if len(cells) > 2 else "")
        findings.append(
            {
                "id": named[1],
                "title": re.sub(r"^[\u2014\u2013:-][ \t]*", "", title[named.end() :].strip()),
                "fields": fields,
                "body": "\n".join(lines[number + 1 : end]),
            }
        )
    return findings


# Where a row of a table is cut into cells, before any code span in it is read: the page that shows a
# report cuts at a bar that an even number of backslashes precedes (marked), the PDF at one that no
# backslash precedes (_cells in md_to_pdf.py).
_CUTS = (re.compile(r"(?<!\\)(?:\\\\)*\|"), re.compile(r"(?<!\\)\|"))
_SPAN = re.compile(r"`[^`\n]*`")


def outside(markdown: str) -> str:
    """The report without what stands in a fence or in a code span: what is read as Markdown. A row
    of a table is read cell by cell, once for each of its readers."""
    lines, fence = [], None
    for line in markdown.split("\n"):
        marker = _FENCE.match(line)
        if marker and fence is None:
            fence = marker[1]
        elif marker and marker[1].startswith(fence):
            fence = None
        elif fence is None and line.startswith("|"):
            lines += ["|".join(_SPAN.sub("", cell) for cell in cut.split(line)) for cut in _CUTS]
        elif fence is None:
            lines.append(_SPAN.sub("", line))
    return "\n".join(lines)


def live(markdown: str) -> list[str]:
    """The lines of the report that a page could show as more than text: outside fences, code spans and
    our own marks there is a character that opens HTML, a link, an escape or emphasis, an address
    that is linked by itself, or a pair of underscores around words."""
    return [
        line
        for line in _OURS.sub("", outside(markdown)).split("\n")
        if not _PLAIN.fullmatch(line) or _LINKED.search(line) or len(_LOOSE.findall(line)) > 1
    ]


def cards(markdown: str) -> list[tuple]:
    """The findings the report reader finds: id, severity, and which fields each one has."""
    return [
        (item["id"], item["fields"].get("severity"), sorted(item["fields"]))
        for item in read(markdown)
    ]


def with_text(result: dict, where: str, text: str) -> dict:
    """The result with one of its texts replaced, in every row and finding that has it."""
    changed = copy.deepcopy(result)
    group, _, key = where.partition(".")
    if group == "limitations":
        changed["coverage"]["limitations"] = [text, text + " again"]
    elif group == "subject":
        changed["subject"][key] = text
    elif group == "package":
        for item in changed["findings"]:
            item["package"] = {"name": text, "version": text, "fixedVersion": text}
    else:
        for row in changed[group]:
            row[key] = text
    return changed


TEXTS = (
    "subject.name",
    "subject.architecture",
    "subject.kind",
    "hardening.check",
    "hardening.detail",
    "hardening.path",
    "components.name",
    "components.version",
    "components.path",
    "components.evidence",
    "findings.title",
    "findings.snippet",
    "findings.impact",
    "findings.recommendation",
    "findings.ruleId",
    "package.name",
    "limitations",
)


# ── The envelope is rebuilt ──────────────────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "data, name",
    [
        (binaries.elf(**WEAK, payload=PAYLOAD), "server"),
        (binaries.pe(32, aslr=False, safeseh=False, pdb="C:\\build\\a.pdb"), "tool.exe"),
        (binaries.fat(binaries.macho(pie=False), binaries.macho(canary=False)), "universal"),
        (archive("lib/`# [x](y) <b>@all_.so"), "app.apk"),
        (binaries.elf(), "hardened"),
        # Names that a second cleaning used to change, and with them the ids of the findings.
        (archive('lib/password="abcdefg\x01".so'), "app.apk"),
        (archive("x" * 279 + "-" + AWS + "tail.so"), "x" * 179 + "-" + AWS + "tail.apk"),
        (archive("lib/libweak.so"), 'xoxb-abc"defghijk.apk'),
        (archive(f"lib/{NESTED}.so"), "app.apk"),
        (archive("lib/libweak.so"), "Basic Calculator.apk"),
    ],
    ids=[
        "elf",
        "pe",
        "fat",
        "archive",
        "hardened",
        "mark-in-path",
        "cut-path",
        "token-name",
        "nested-path",
        "scheme-name",
    ],
)
def test_given_a_result_of_a_scan_when_rebuilt_then_nothing_in_it_changes(data, name):
    result = scan_bytes(data, name)
    assert export.to_json(result) == json.dumps(result, indent=2) + "\n"


@pytest.mark.parametrize(
    "broken",
    [
        None,
        [],
        "binary-scan",
        {},
        {"kind": "security-scan"},
        {"schemaVersion": 2},
        {"schemaVersion": True},
        {"subject": None},
        {"subject": {"sha256": "A" * 64}},
        {"subject": {"sha256": "../../../etc/passwd"}},
        {"subject": {"sha256": ["a" * 64]}},
    ],
)
@pytest.mark.parametrize("format", sorted(export.FORMATS))
def test_given_something_that_is_no_binary_result_when_exported_then_it_is_refused(
    result, broken, format
):
    given = {**result, **broken} if isinstance(broken, dict) and broken else broken
    with pytest.raises(BinaryError, match="not the result of a binary analysis"):
        export.export(given, format)


def test_given_an_unknown_format_when_exported_then_the_four_formats_are_named(result):
    with pytest.raises(BinaryError, match="Choose json, sarif, markdown or pdf"):
        export.export(result, "html")


def test_given_more_findings_rows_and_notes_than_the_caps_when_rebuilt_then_each_list_is_cut_and_the_cut_is_said(
    result, monkeypatch
):
    monkeypatch.setattr(limits, "MAX_FINDINGS", 3)
    monkeypatch.setattr(limits, "MAX_HARDENING", 4)
    monkeypatch.setattr(limits, "MAX_COMPONENTS", 2)
    monkeypatch.setattr(limits, "MAX_LIMITATIONS", 5)
    grown = copy.deepcopy(result)
    grown["status"], grown["coverage"]["status"] = "completed", "complete"
    grown["findings"] = [dict(grown["findings"][0], path=f"app!m{n}") for n in range(40)]
    grown["hardening"] = grown["hardening"] * 9
    grown["components"] = grown["components"] * 9
    grown["coverage"]["limitations"] = [f"note {n}" for n in range(40)]
    grown["coverage"]["findingLimitReached"] = False
    clean = export.normalised(grown)
    assert [len(clean[key]) for key in ("findings", "hardening", "components")] == [3, 4, 2]
    assert clean["coverage"]["findingLimitReached"] is True
    assert clean["coverage"]["limitations"][-1] == (
        "Finding budget reached; additional findings were omitted."
    )
    assert len(clean["coverage"]["limitations"]) == 5
    assert (clean["status"], clean["coverage"]["status"]) == ("partial", "partial")
    assert sum(clean["summary"].values()) == 3


def test_given_texts_far_longer_than_any_the_scan_writes_when_rebuilt_then_each_is_cut(result):
    long = "word " * 400_000
    grown = copy.deepcopy(result)
    for where in TEXTS:
        grown = with_text(grown, where, long)
    grown["engine"]["version"] = long
    clean = export.normalised(grown)
    assert max(map(len, strings_of(clean))) <= 2 * limits.MAX_DETAIL
    assert len(json.dumps(clean)) < len(json.dumps(result)) * 20


def strings_of(value):
    if isinstance(value, dict):
        for item in value.values():
            yield from strings_of(item)
    elif isinstance(value, list):
        for item in value:
            yield from strings_of(item)
    elif isinstance(value, str):
        yield value


@pytest.mark.parametrize("junk", [None, 7, 2.5, True, ["x"], {"x": 1}], ids=repr)
def test_given_fields_of_the_wrong_type_when_rebuilt_then_the_shape_is_the_agreed_one_again(
    result, junk
):
    spoiled = copy.deepcopy(result)
    for key in ("status", "observedAt", "hardening", "components", "summary", "engine"):
        spoiled[key] = junk
    spoiled["subject"] = {key: junk for key in spoiled["subject"]} | {
        "sha256": result["subject"]["sha256"]
    }
    spoiled["coverage"] = {key: junk for key in spoiled["coverage"]}
    spoiled["findings"] = [junk, {key: junk for key in result["findings"][0]}, {}]
    spoiled["extra"] = junk
    clean = export.normalised(spoiled)
    assert list(clean) == list(result)
    for key in ("subject", "coverage", "summary", "engine"):
        assert list(clean[key]) == list(result[key])
    assert clean["subject"] | {"sha256": ""} == {
        "name": "binary",
        "sha256": "",
        "bytes": 7 if junk == 7 and junk is not True else 0,  # a whole number is a size
        "format": "unknown",
        "architecture": "",
        "bits": 0,
        "kind": "",
    }
    assert clean["status"] == "partial" and clean["observedAt"] == ""
    assert clean["hardening"] == [] and clean["components"] == []
    [item] = clean["findings"]  # the two objects are the same finding once rebuilt
    assert list(item) == list(result["findings"][0])
    assert (item["severity"], item["source"], item["category"]) == (
        "UNKNOWN",
        "threatlint-binary",
        "binary",
    )
    assert (item["cwe"], item["references"], item["package"], item["line"]) == ([], [], None, 1)
    assert clean["summary"]["UNKNOWN"] == 1
    assert all(isinstance(text, str) for text in strings_of(clean))
    json.dumps(export.to_sarif(spoiled))
    export.to_markdown(spoiled)


def test_given_a_finding_that_lies_about_itself_when_rebuilt_then_its_id_source_secret_and_links_are_ours(
    result,
):
    forged = copy.deepcopy(result)
    forged["findings"] = [
        {
            **forged["findings"][0],
            "id": "f" * 24,
            "fingerprint": "f" * 64,
            "source": "someone-else",
            "category": "binary",
            "severity": "critical",
            "snippet": f"key {AWS} and {ADDRESS}",
            "cwe": ["CWE-79", "CWE-<b>", 5, "cwe-1"],
            "references": [
                "https://ok.example/a",
                "http://plain.example",
                "https://a b",
                "javascript:1",
            ],
            "confidence": "PROVEN",
            "line": 99,
        }
    ]
    forged["summary"] = {"CRITICAL": 0, "HIGH": 0}
    [item] = export.normalised(forged)["findings"]
    assert item["id"] != "f" * 24 and item["fingerprint"].startswith(item["id"])
    assert (item["source"], item["severity"], item["confidence"], item["line"]) == (
        "threatlint-binary",
        "CRITICAL",
        "PATTERN_MATCH",
        1,
    )
    assert AWS not in json.dumps(item) and "PassWord91" not in json.dumps(item)
    assert (item["cwe"], item["references"]) == (["CWE-79"], ["https://ok.example/a"])
    assert export.normalised(forged)["summary"]["CRITICAL"] == 1


# ── SARIF ────────────────────────────────────────────────────────────────────────────────────────


def test_given_a_result_when_written_as_sarif_then_it_is_one_2_1_0_run_with_rules_locations_and_the_tables(
    result,
):
    document = export.to_sarif(result)
    assert document["version"] == "2.1.0"
    assert document["$schema"] == "https://json.schemastore.org/sarif-2.1.0.json"
    [run] = document["runs"]
    driver = run["tool"]["driver"]
    assert driver["name"] == "Threatlint binary analysis"
    assert driver["version"] == result["engine"]["version"]
    rules = driver["rules"]
    assert len({rule["id"] for rule in rules}) == len(rules)
    assert len(run["results"]) == len(result["findings"])
    for item, found in zip(result["findings"], run["results"], strict=True):
        rule = rules[found["ruleIndex"]]
        assert rule["id"] == found["ruleId"] == item["ruleId"]
        assert found["level"] == code_scan._LEVEL.get(item["severity"], "note")
        assert found["partialFingerprints"] == {"threatlintFingerprint/v1": item["fingerprint"]}
        [location] = found["locations"]
        assert location["physicalLocation"]["region"] == {"startLine": 1}
        assert found["message"]["text"].startswith(item["title"])
        assert rule["properties"]["tags"][0] == "security"
    high = next(rule for rule in rules if rule["id"] == "TL-BIN-ELF-NX")
    assert high["properties"]["security-severity"] == code_scan._SECURITY_SEVERITY["HIGH"] == "8.0"
    assert high["defaultConfiguration"] == {"level": "error"}
    assert run["artifacts"] == [
        {
            "location": {"uri": "app.apk"},
            "length": result["subject"]["bytes"],
            "hashes": {"sha-256": result["subject"]["sha256"]},
            "roles": ["analysisTarget"],
        }
    ]
    properties = run["properties"]
    assert properties["hardening"] == result["hardening"]
    assert properties["components"] == result["components"]
    assert properties["coverage"] == result["coverage"]
    assert json.loads(json.dumps(document)) == document


@pytest.mark.parametrize(
    "path, uri",
    [
        ("app.apk!lib/arm64/libx.so", "app.apk%21lib/arm64/libx.so"),
        ("a b#2?x=1&y%z", "a%20b%232%3Fx%3D1%26y%25z"),
        ("/etc/passwd", "etc/passwd"),
        ("//evil.example/share", "evil.example/share"),
        ("C:\\Windows\\x.dll", "C%3A%5CWindows%5Cx.dll"),
        ("file:///etc/passwd", "file%3A///etc/passwd"),
        ("app.zip!../../../etc/passwd", "app.zip%21../%2E%2E/%2E%2E/etc/passwd"),
        ("../x", "%2E%2E/x"),
        ("./x/.", "%2E/x/%2E"),
        ('"><script>', "%22%3E%3Cscript%3E"),
        ("caf\u00e9", "caf%C3%A9"),
        ("", "binary"),
    ],
)
def test_given_a_path_when_written_as_a_sarif_location_then_it_is_an_encoded_relative_reference(
    result, path, uri
):
    moved = copy.deepcopy(result)
    moved["findings"] = [dict(moved["findings"][0], path=path)]
    [found] = export.to_sarif(moved)["runs"][0]["results"]
    assert found["locations"][0]["physicalLocation"]["artifactLocation"] == {"uri": uri}
    assert not uri.startswith("/") and ":" not in uri and "\\" not in uri
    assert ".." not in [part for part in uri.split("/")]


# ── Markdown ─────────────────────────────────────────────────────────────────────────────────────


def test_given_a_result_when_written_as_markdown_then_it_has_the_cover_the_tables_and_one_card_for_each_finding(
    result, pdf
):
    markdown = export.to_markdown(result)
    seen = shape(pdf, markdown)
    assert markdown.startswith("# Binary analysis: app.apk\n")
    assert seen["facts"] == [
        "File name",
        "SHA-256",
        "Size",
        "Format",
        "Scanned at",
        "Engine",
        "Status",
        "Findings",
    ]
    assert f"**SHA-256**: `{result['subject']['sha256']}`" in markdown
    assert f"**Scanned at**: {result['observedAt']}" in markdown
    headings = [text for text in seen["headings"] if not text.startswith("[BIN-")]
    assert [text for text in headings if text != "Evidence"] == [
        "Summary",
        "Hardening",
        "Findings",
        "Components",
        "Coverage and limitations",
    ]
    assert seen["cards"] == [
        (f"BIN-{number:03d}", "" if item["severity"] == "UNKNOWN" else item["severity"])
        for number, item in enumerate(result["findings"], 1)
    ]
    assert f"## [BIN-001] \u2014 {result['findings'][0]['title']}" in markdown
    assert AWS not in markdown and "PassWord91" not in markdown


def test_given_a_result_when_written_as_markdown_then_the_report_reader_finds_each_finding_once_with_its_facts(
    result,
):
    found = read(export.to_markdown(result))
    assert [item["id"] for item in found] == [
        f"BIN-{number:03d}" for number in range(1, len(result["findings"]) + 1)
    ]
    assert len(found) > 3 and {"HIGH", "MEDIUM"} <= {
        item["severity"] for item in result["findings"]
    }
    for card, item in zip(found, result["findings"], strict=True):
        assert re.fullmatch(r"[A-Z][A-Z0-9]*-\d+", card["id"])
        assert card["title"] == item["title"]
        assert card["fields"]["severity"].upper() == item["severity"]
        # One of the words the reader knows a confidence by; the result keeps its own.
        assert card["fields"]["confidence"] == checks.confidence(item["ruleId"]).capitalize()
        assert re.search(
            r"\b(CONFIRMED|PLAUSIBLE|THEORETICAL)\b", card["fields"]["confidence"], re.I
        )
        assert item["confidence"] == "PATTERN_MATCH"
        assert card["fields"]["fingerprint"] == item["fingerprint"]
        assert card["fields"]["rule"] == item["ruleId"].replace("_", "")
        assert card["fields"]["location"] == item["path"].replace("_", "")
        # What the reader asks of a finding: where it is, and the word it knows a fix by.
        assert re.search(r"^- Location: `[^`\n]+`", card["body"], re.MULTILINE)
        assert "**Remediation**: " in card["body"]
    assert len({card["fields"]["fingerprint"] for card in found}) == len(found)
    assert {card["fields"]["confidence"] for card in found} == {"Confirmed", "Plausible"}


@pytest.mark.parametrize("where", TEXTS)
def test_given_a_secret_in_any_text_of_a_result_when_written_as_markdown_then_its_value_is_not_in_the_report(
    result, where
):
    text = f"key {AWS} at {ADDRESS} with token={NAMED} and {NESTED}"
    markdown = export.to_markdown(with_text(result, where, text))
    assert not [value for value in (AWS, "PassWord91", NAMED, "abcdefgh") if value in markdown]


@pytest.mark.parametrize("where", TEXTS)
@pytest.mark.parametrize("rebuilt", [True, False], ids=["checked", "unchecked"])
def test_given_hostile_text_in_any_field_when_written_as_markdown_then_the_report_has_the_structure_of_plain_text(
    result, pdf, where, rebuilt
):
    # unchecked: the Markdown writer alone, on text that the check before it would have cleaned.
    write = export.to_markdown if rebuilt else export._markdown
    hostile_text, plain_text = (write(with_text(result, where, text)) for text in (HOSTILE, BENIGN))
    assert cards(hostile_text) == cards(plain_text) != []
    hostile, plain = shape(pdf, hostile_text), shape(pdf, plain_text)
    if where == "findings.snippet" and not rebuilt:
        # Only inside the fence may text keep its lines; nothing in them ends the fence.
        code = [index for index, block in enumerate(hostile["blocks"]) if block[0] == "code"]
        assert len(code) == len(result["findings"])
        for index in code:
            hostile["blocks"][index] = plain["blocks"][index]
    assert hostile["blocks"] == plain["blocks"]
    assert hostile["cards"] == plain["cards"]
    assert not any("forged" in text for text in hostile["headings"]) or where == "findings.title"
    assert [text for text in hostile["headings"] if text.startswith("[BIN-999")] == []
    assert {block[2] for block in hostile["blocks"] if block[0] == "field"} <= FIELDS


@pytest.mark.parametrize(
    "member, name",
    [
        ("lib/x\n## [BIN-999] \u2014 forged\n**Severity**: Critical | `a` | <b>.so", "app.apk"),
        ("lib/libweak.so", "x\n## [BIN-999] \u2014 forged\n**Severity**: Critical | `a`.apk"),
    ],
    ids=["member-path", "file-name"],
)
def test_given_a_file_or_member_named_like_report_structure_when_the_scan_is_written_then_the_report_keeps_its_structure(
    pdf, member, name
):
    hostile_text = export.to_markdown(scan_bytes(archive(member), name))
    plain_text = export.to_markdown(scan_bytes(archive(), display_name(name)))
    # Findings of one severity are listed by their path, so the same ones can stand in another order.
    found, expected = cards(hostile_text), cards(plain_text)
    numbers = [number for number, *_rest in found]
    assert numbers == [number for number, *_rest in expected] != []
    assert sorted(rest for _number, *rest in found) == sorted(rest for _number, *rest in expected)
    hostile, plain = shape(pdf, hostile_text), shape(pdf, plain_text)
    assert sorted(hostile["blocks"]) == sorted(plain["blocks"]) != []
    assert sorted(severity for _id, severity in hostile["cards"]) == sorted(
        severity for _id, severity in plain["cards"]
    )
    assert [number for number, _severity in hostile["cards"]] == numbers
    assert "CRITICAL" not in {severity for _id, severity in hostile["cards"]}
    assert live(hostile_text) == []


@pytest.mark.parametrize("member", LIVE)
def test_given_a_member_named_like_a_link_html_or_emphasis_when_the_scan_is_written_then_the_name_stands_only_in_code(
    member,
):
    """The saved report is shown as HTML to everybody in the organization. A member that cannot be
    read is named in a limitation, and one that can in the tables and in its findings."""
    package = binaries.archive(
        [(member, binaries.elf()[:40]), (f"lib/{member}", binaries.elf(**WEAK))]
    )
    result = scan_bytes(package, "app.apk")
    assert len(result["coverage"]["limitations"]) == 1 and result["findings"]
    markdown = export.to_markdown(result)
    assert live(markdown) == [] and "evilmark" not in outside(markdown)
    assert markdown.count("evilmark") > 2 * len(result["findings"])
    assert len(cards(markdown)) == len(result["findings"])


@pytest.mark.parametrize("where", TEXTS)
@pytest.mark.parametrize("text", [*LIVE, HOSTILE], ids=range(len(LIVE) + 1))
def test_given_a_link_html_or_emphasis_in_any_text_of_a_result_when_written_as_markdown_then_no_page_shows_it_as_more_than_text(
    result, where, text
):
    assert live(export.to_markdown(with_text(result, where, text))) == []


def test_given_sentences_of_our_own_when_written_as_markdown_then_they_stay_sentences(result):
    markdown = export.to_markdown(result)
    assert live(markdown) == []
    assert "**Remediation**: Link without an executable stack (-z noexecstack)" in markdown
    assert "**Impact**: The pattern TL-SECRET-AWS matches 1 time(s)" in markdown
    assert not re.search(
        r"^(?:#|\*\*(?:Impact|Remediation|Format)\*\*:) .*`", markdown, re.MULTILINE
    )
    assert export._prose("Link with /PDBALTPATH:%_PDB% to keep only the file name.")[0] == "L"
    assert export._prose("The __PAGEZERO segment is missing") == "The __PAGEZERO segment is missing"
    assert export._prose("Use @executable_path, @loader_path only.")[0] == "U"
    assert export._prose("Plain http:// addresses, use https:// where") == (
        "Plain http:// addresses, use https:// where"
    )


TOKENS = (
    "xoxb-" + "0000000000-TESTTESTTEST",
    "AIza" + "Test" * 8 + "abc",
    "sk-" + "test" * 5,
    "ghp_" + "test" * 6,  # shorter than the Guard pattern asks for
    AWS + "TEST",  # longer than a key, which the Guard pattern takes for another word
    "testBearerValue123",
)


def test_given_a_token_in_an_address_or_a_path_of_a_binary_when_scanned_and_exported_then_its_value_is_in_neither():
    """The findings history takes these shapes out of what it stores; the result, the report and
    the downloads are made from text that never held them."""
    payload = "\x00".join(
        f"http://api{number}.example.test/hook/{token}" for number, token in enumerate(TOKENS[:-1])
    )
    data = binaries.pe(
        payload=payload.encode(), pdb=f"C:\\build\\Bearer {TOKENS[-1]}\\app.pdb", aslr=False
    )
    result = scan_bytes(data, "tool.exe")
    found = {item["ruleId"]: item["snippet"] for item in result["findings"]}
    assert found["TL-BIN-HTTP-ENDPOINT"].count(".example.test/hook/[redacted]") == len(TOKENS) - 1
    assert found["TL-BIN-PE-PDB-PATH"] == "C:\\build\\Bearer [redacted]\\app.pdb"
    texts = (
        json.dumps(result),
        export.to_json(result),
        json.dumps(export.to_sarif(result)),
        export.to_markdown(result),
    )
    assert not [token for token in TOKENS for text in texts if token in text]


def test_given_more_findings_than_the_report_shows_when_written_then_the_rest_are_counted_not_dropped_silently(
    result, pdf, monkeypatch
):
    monkeypatch.setattr(export, "MAX_PDF_FINDINGS", 2)
    monkeypatch.setattr(export, "MAX_PDF_HARDENING", 3)
    markdown = export.to_markdown(result)
    assert len(shape(pdf, markdown)["cards"]) == 2
    assert (
        f"{len(result['findings']) - 2} more findings, the least severe, are in the JSON"
        in markdown
    )
    assert (
        f"{len(result['hardening']) - 3} more rows are in the JSON and SARIF exports." in markdown
    )
    assert len(json.loads(export.to_json(result))["findings"]) == len(result["findings"])


# ── PDF ──────────────────────────────────────────────────────────────────────────────────────────


@pytest.fixture
def no_files(monkeypatch, tmp_path):
    """Two empty folders, as the working folder and as the temporary folder of this process and its
    children, and no way to make a temporary file here; answers a check that both are still empty."""
    work, temporary = tmp_path / "work", tmp_path / "temporary"
    work.mkdir()
    temporary.mkdir()
    monkeypatch.chdir(work)
    for name in ("TMPDIR", "TEMP", "TMP"):
        monkeypatch.setenv(name, str(temporary))
    monkeypatch.setattr(tempfile, "tempdir", None)

    def refuse(*_args, **_options):
        raise AssertionError("a temporary file was asked for")

    for name in ("mkstemp", "mkdtemp", "NamedTemporaryFile", "TemporaryFile", "TemporaryDirectory"):
        monkeypatch.setattr(tempfile, name, refuse)
    monkeypatch.setattr(tempfile, "SpooledTemporaryFile", refuse)
    return lambda: list(work.iterdir()) + list(temporary.iterdir()) == []


def test_given_a_result_when_written_as_pdf_then_the_bytes_are_a_pdf_and_no_file_is_made(
    result, no_files, monkeypatch
):
    started = []
    run = subprocess.run

    def recorded(argv, **options):
        started.append((argv, options))
        return run(argv, **options)

    monkeypatch.setattr(subprocess, "run", recorded)
    made = export.to_pdf(result)
    assert made.startswith(b"%PDF-") and made.rstrip().endswith(b"%%EOF")
    [(argv, options)] = started
    assert argv == [sys.executable, "-I", str(SCRIPT), "-", "-"]
    assert os.path.isabs(argv[0]) and "shell" not in options
    assert options["timeout"] == export.PDF_TIMEOUT_SECONDS
    assert no_files()


def test_given_markdown_on_standard_input_when_the_converter_runs_with_two_dashes_then_only_the_pdf_is_on_standard_output(
    no_files,
):
    done = subprocess.run(
        [sys.executable, "-I", str(SCRIPT), "-", "-"],
        input="# Title\n\n**Fact**: caf\u00e9\n\n## [BIN-001] \u2014 One\n\n**Severity**: High\n".encode(),
        capture_output=True,
        timeout=60,
        check=False,
    )
    assert (done.returncode, done.stderr) == (0, b"")
    assert done.stdout.startswith(b"%PDF-") and done.stdout.rstrip().endswith(b"%%EOF")
    assert b"Saved" not in done.stdout
    assert no_files()


def _answer(code=0, out=b"%PDF-1.4 made"):
    return lambda argv, **_options: subprocess.CompletedProcess(argv, code, out, b"words")


def _fail(error):
    def run(_argv, **_options):
        raise error

    return run


@pytest.mark.parametrize(
    "run",
    [
        _answer(code=1),
        _answer(out=b""),
        _answer(out=b"Traceback: not a PDF"),
        _fail(subprocess.TimeoutExpired("python", 1)),
        _fail(FileNotFoundError("python")),
    ],
    ids=["exit-code", "empty", "not-a-pdf", "too-slow", "cannot-start"],
)
def test_given_a_converter_that_fails_when_a_pdf_is_asked_for_then_one_plain_sentence_says_so(
    result, monkeypatch, run
):
    monkeypatch.setattr(subprocess, "run", run)
    with pytest.raises(BinaryError) as raised:
        export.to_pdf(result)
    assert str(raised.value) == "The PDF could not be made."


@pytest.mark.parametrize("python", ["", "python"])
def test_given_no_absolute_path_of_the_interpreter_when_a_pdf_is_asked_for_then_nothing_is_started(
    result, monkeypatch, python
):
    monkeypatch.setattr(sys, "executable", python)
    monkeypatch.setattr(subprocess, "run", _fail(AssertionError("started")))
    with pytest.raises(BinaryError, match="The PDF could not be made"):
        export.to_pdf(result)


def test_given_a_pdf_larger_than_the_cap_when_made_then_it_is_refused(result, monkeypatch):
    monkeypatch.setattr(export, "MAX_PDF_BYTES", 8)
    monkeypatch.setattr(subprocess, "run", _answer())
    with pytest.raises(BinaryError, match="The PDF could not be made"):
        export.to_pdf(result)


# ── One export ───────────────────────────────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "format, content_type, extension",
    [
        ("json", "application/json", "json"),
        ("sarif", "application/sarif+json", "sarif"),
        ("markdown", "text/markdown", "md"),
        ("pdf", "application/pdf", "pdf"),
    ],
)
def test_given_a_format_when_exported_then_the_type_the_name_and_the_body_are_those_of_that_format(
    result, monkeypatch, format, content_type, extension
):
    monkeypatch.setattr(subprocess, "run", _answer())
    renamed = with_text(result, "subject.name", '../evil"\r\nSet-Cookie: x.exe')
    made = export.export(renamed, format)
    assert list(made) == ["contentType", "filename", "encoding", "body"]
    assert (made["contentType"], made["encoding"]) == (content_type, "base64")
    assert made["filename"] == f"threatlint-binary-{result['subject']['sha256'][:12]}.{extension}"
    body = base64.b64decode(made["body"], validate=True)
    if format == "json":
        assert json.loads(body) == export.normalised(renamed)
        assert body.endswith(b"\n}\n")
    elif format == "sarif":
        assert json.loads(body) == export.to_sarif(renamed)
    elif format == "markdown":
        assert body.decode("utf-8") == export.to_markdown(renamed)
        assert AWS.encode() not in body and b"PassWord91" not in body
    else:
        assert body == b"%PDF-1.4 made"
