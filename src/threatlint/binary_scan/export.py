"""A binary analysis result as JSON, SARIF 2.1.0, Markdown or PDF, made when asked and kept nowhere.

A result can come back from the Workbench, and much of its text was taken from the analysed file, so
nothing in it is trusted. ``normalised`` rebuilds the envelope from the known fields only, with every
text cleaned and every list cut, before any writer reads it. In the Markdown no such text ever starts
a line outside a code fence, so it cannot become a heading, a field or a finding of its own, and text
that could be read as a link, as HTML or as emphasis stands in a code span, where it is shown as it is.
"""

from __future__ import annotations

import base64
import json
import os
import re
import subprocess
import sys
from pathlib import Path
from urllib.parse import quote

from threatlint import __version__
from threatlint.code_scan import _LEVEL, _SECURITY_SEVERITY
from threatlint.security_scanner.normalize import SEVERITIES, sort_findings

from . import checks, formats, limits, strings
from .limits import BinaryError
from .scan import ENGINE, display_name

__all__ = [
    "FORMATS",
    "MAX_RESULT_CHARS",
    "export",
    "normalised",
    "to_json",
    "to_markdown",
    "to_pdf",
    "to_sarif",
]

# format -> (content type, file extension). The Workbench checks an export against the same table.
FORMATS = {
    "json": ("application/json", "json"),
    "sarif": ("application/sarif+json", "sarif"),
    "markdown": ("text/markdown", "md"),
    "pdf": ("application/pdf", "pdf"),
}
MAX_RESULT_CHARS = 20 * 1024 * 1024  # of one result as JSON; the Workbench refuses a larger one too
MAX_PDF_BYTES = 64 * 1024 * 1024
# Cards in the Markdown and the PDF made from it; every finding is in the JSON and SARIF exports.
MAX_PDF_FINDINGS = 500
MAX_PDF_HARDENING = 1000  # rows of the hardening table in the Markdown and the PDF
PDF_TIMEOUT_SECONDS = 120
SCRIPT = Path(__file__).resolve().parent.parent / "data" / "scripts" / "md_to_pdf.py"

NOT_A_RESULT = "This is not the result of a binary analysis."
NO_FORMAT = "Choose json, sarif, markdown or pdf."
NO_PDF = "The PDF could not be made."

_TOOL = "Threatlint binary analysis"
_INFORMATION = "https://github.com/Threatlint/threatlint"
_FINDING_LIMIT = "Finding budget reached; additional findings were omitted."
_STATES = (checks.PASS, checks.FAIL, checks.NOT_APPLICABLE, checks.UNKNOWN)
_CATEGORIES = ("binary", "secrets")
_CONFIDENCE = ("PATTERN_MATCH", "ENGINE_REPORTED", "MODEL_REPORTED")
_FORMAT_NAMES = {
    formats.ELF: "ELF",
    formats.PE: "PE",
    formats.MACHO: "Mach-O",
    formats.MACHO_FAT: "Universal Mach-O",
    formats.ZIP: "ZIP-based container",
}
_STATE_NAMES = {
    checks.PASS: "Pass",
    checks.FAIL: "Fail",
    checks.NOT_APPLICABLE: "Not applicable",
    checks.UNKNOWN: "Unknown",
}
_SHA256 = re.compile(r"[0-9a-f]{64}")
_MOMENT = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z")
_CWE = re.compile(r"CWE-[0-9]{1,5}")
_REFERENCE = re.compile(r"https://[A-Za-z0-9._~:/?#@!$&()+,;=%-]{1,300}")
_TILDES = re.compile(r"~+")
_MAX_PATH = limits.MAX_NAME + 2 * limits.MAX_MEMBER_PATH


# ── The envelope, rebuilt from what may be anybody's data ───────────────────────────────────────


def _text(value: object, limit: int = limits.MAX_DETAIL) -> str:
    """One text of the result: a string only, cleaned as text from a binary is, cut to limit."""
    if not isinstance(value, str):
        return ""
    return strings.clean(value, limit)


def _word(value: object, limit: int, allowed: str = r"\w.,+() -") -> str:
    """A short label such as an architecture or a version: a plain set of characters only."""
    return re.sub(f"[^{allowed}]", "_", _text(value, limit), flags=re.ASCII)


def _count(value: object, fallback: int = 0) -> int:
    whole = isinstance(value, int) and not isinstance(value, bool)
    return value if whole and 0 <= value < 2**53 else fallback


def _rows(value: object, cap: int) -> list[dict]:
    """The first cap entries of a list that are objects; anything else is left out."""
    return [
        row for row in (value if isinstance(value, list) else [])[:cap] if isinstance(row, dict)
    ]


def _record(value: object) -> dict:
    return value if isinstance(value, dict) else {}


def _finding(raw: dict, name: str) -> dict:
    package = raw.get("package")
    if isinstance(package, dict):
        package = {key: _word(package.get(key), 100) for key in ("name", "version", "fixedVersion")}
    else:
        package = None
    category = raw.get("category")
    confidence = raw.get("confidence")
    return checks.report(
        name=name,
        path=_text(raw.get("path"), _MAX_PATH),
        category=category if category in _CATEGORIES else "binary",
        rule=_word(raw.get("ruleId"), 80, r"\w.-") or "TL-BIN-UNKNOWN",
        title=_text(raw.get("title")) or "Finding",
        severity=_text(raw.get("severity"), 20),
        snippet=_text(raw.get("snippet")),
        impact=_text(raw.get("impact")),
        recommendation=_text(raw.get("recommendation")),
        cwe=[
            item
            for item in (raw.get("cwe") if isinstance(raw.get("cwe"), list) else [])[:8]
            if isinstance(item, str) and _CWE.fullmatch(item)
        ],
        references=[
            item
            for item in (raw.get("references") if isinstance(raw.get("references"), list) else [])[
                :8
            ]
            if isinstance(item, str) and _REFERENCE.fullmatch(item)
        ],
        package=package,
        confidence=confidence if confidence in _CONFIDENCE else "PATTERN_MATCH",
    )


def normalised(result: object) -> dict:
    """The envelope again, from the known fields only: every text cleaned, every number and list
    bounded, ids and the summary worked out anew. BinaryError when it is not a binary analysis result."""
    if (
        not isinstance(result, dict)
        or result.get("kind") != "binary-scan"
        or result.get("schemaVersion") != 1
        or isinstance(result.get("schemaVersion"), bool)
    ):
        raise BinaryError(NOT_A_RESULT)
    subject = _record(result.get("subject"))
    sha256 = subject.get("sha256")
    if not isinstance(sha256, str) or not _SHA256.fullmatch(sha256):
        raise BinaryError(NOT_A_RESULT)
    kind = subject.get("format")
    bits = subject.get("bits")
    observed = result.get("observedAt")
    name = display_name(_text(subject.get("name"), 4 * limits.MAX_NAME))

    listed = result.get("findings") if isinstance(result.get("findings"), list) else []
    findings = {}
    for raw in _rows(listed, limits.MAX_FINDINGS):
        item = _finding(raw, name)
        findings.setdefault(item["id"], item)
    findings = sort_findings(list(findings.values()))

    coverage = _record(result.get("coverage"))
    members = _record(coverage.get("members"))
    bounds = _record(coverage.get("limits"))
    limit_reached = coverage.get("findingLimitReached") is True or len(listed) > limits.MAX_FINDINGS
    said = coverage.get("limitations") if isinstance(coverage.get("limitations"), list) else []
    notes = [_text(note, _MAX_PATH + limits.MAX_DETAIL) for note in said[: limits.MAX_LIMITATIONS]]
    notes = list(dict.fromkeys(note for note in notes if note))
    if limit_reached and _FINDING_LIMIT not in notes:
        notes = [*notes[: limits.MAX_LIMITATIONS - 1], _FINDING_LIMIT]
    partial = bool(notes) or result.get("status") != "completed"
    return {
        "schemaVersion": 1,
        "kind": "binary-scan",
        "status": "partial" if partial else "completed",
        "observedAt": observed if isinstance(observed, str) and _MOMENT.fullmatch(observed) else "",
        "subject": {
            "name": name,
            "sha256": sha256,
            "bytes": _count(subject.get("bytes")),
            "format": kind if kind in tuple(_FORMAT_NAMES) else formats.UNKNOWN,
            "architecture": _word(subject.get("architecture"), 200),
            "bits": bits if isinstance(bits, int) and bits in (32, 64) else 0,
            "kind": _word(subject.get("kind"), 40),
        },
        "hardening": [
            {
                "id": _word(row.get("id"), 80, r"\w.-"),
                "check": _text(row.get("check"), 120),
                "state": row.get("state") if row.get("state") in _STATES else checks.UNKNOWN,
                "detail": _text(row.get("detail")),
                "path": _text(row.get("path"), _MAX_PATH),
            }
            for row in _rows(result.get("hardening"), limits.MAX_HARDENING)
        ],
        "components": [
            {
                "name": _text(row.get("name"), 100),
                "version": _word(row.get("version"), 60),
                "path": _text(row.get("path"), _MAX_PATH),
                "evidence": _text(row.get("evidence")),
            }
            for row in _rows(result.get("components"), limits.MAX_COMPONENTS)
        ],
        "findings": findings,
        "coverage": {
            "status": "partial" if partial else "complete",
            "members": {key: _count(members.get(key)) for key in ("listed", "analysed", "skipped")},
            "limits": {
                "maxBytes": _count(bounds.get("maxBytes"), limits.MAX_BINARY_BYTES),
                "maxMembers": _count(bounds.get("maxMembers"), limits.MAX_MEMBERS),
                "maxFindings": _count(bounds.get("maxFindings"), limits.MAX_FINDINGS),
            },
            "findingLimitReached": limit_reached,
            "limitations": notes,
        },
        "summary": {
            severity: sum(item["severity"] == severity for item in findings)
            for severity in SEVERITIES
        },
        "engine": {
            "id": ENGINE,
            "version": _word(_record(result.get("engine")).get("version"), 40, r"\w.+-")
            or __version__,
        },
    }


# ── JSON and SARIF ──────────────────────────────────────────────────────────────────────────────


def to_json(result: dict) -> str:
    """The envelope as indented JSON."""
    return json.dumps(normalised(result), indent=2) + "\n"


def _uri(path: str) -> str:
    """A path of the result as a relative URI reference: every part percent-encoded, no scheme, no
    drive, no leading slash and no part that climbs out of a folder."""
    parts = [quote(part, safe="") for part in path.split("/")]
    parts = ["%2E" * len(part) if part in (".", "..") else part for part in parts]
    return "/".join(parts).lstrip("/") or "binary"


def to_sarif(result: dict) -> dict:
    """SARIF 2.1.0 with one run. A finding is located at its binary, or its member of an archive,
    on line 1; the hardening table, the components and the coverage are properties of the run."""
    return _sarif(normalised(result))


def _sarif(result: dict) -> dict:
    subject = result["subject"]
    rules: dict[str, dict] = {}
    worst: dict[str, str] = {}
    results = []
    for item in result["findings"]:
        identifier = item["ruleId"]
        known = checks.RULES.get(identifier)
        if identifier not in rules:
            rules[identifier] = {
                "id": identifier,
                "name": identifier,
                "shortDescription": {"text": (known.title if known else item["title"])[:200]},
                "fullDescription": {"text": known.impact if known else item["impact"]},
                "help": {"text": item["recommendation"]},
                "properties": {"tags": ["security", *item["cwe"]]},
            }
            worst[identifier] = item["severity"]
        if SEVERITIES.index(item["severity"]) < SEVERITIES.index(worst[identifier]):
            worst[identifier] = item["severity"]
        results.append(
            {
                "ruleId": identifier,
                "ruleIndex": list(rules).index(identifier),
                "level": _LEVEL.get(item["severity"], "note"),
                "message": {
                    "text": f"{item['title']}. {item['impact']} "
                    f"Recommendation: {item['recommendation']}"
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": _uri(item["path"])},
                            "region": {"startLine": 1},
                        }
                    }
                ],
                "partialFingerprints": {"threatlintFingerprint/v1": item["fingerprint"]},
                "properties": {
                    "id": item["id"],
                    "severity": item["severity"],
                    "category": item["category"],
                    "confidence": item["confidence"],
                    "path": item["path"],
                    "evidence": item["snippet"],
                    "deterministic": True,
                },
            }
        )
    for identifier, rule in rules.items():
        rule["defaultConfiguration"] = {"level": _LEVEL.get(worst[identifier], "note")}
        if worst[identifier] in _SECURITY_SEVERITY:
            rule["properties"]["security-severity"] = _SECURITY_SEVERITY[worst[identifier]]
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": _TOOL,
                        "informationUri": _INFORMATION,
                        "version": result["engine"]["version"],
                        "rules": list(rules.values()),
                    }
                },
                "artifacts": [
                    {
                        "location": {"uri": _uri(subject["name"])},
                        "length": subject["bytes"],
                        "hashes": {"sha-256": subject["sha256"]},
                        "roles": ["analysisTarget"],
                    }
                ],
                "results": results,
                "properties": {
                    "deterministic": True,
                    "status": result["status"],
                    "observedAt": result["observedAt"],
                    "subject": subject,
                    "hardening": result["hardening"],
                    "components": result["components"],
                    "coverage": result["coverage"],
                    "summary": result["summary"],
                },
            }
        ],
    }


# ── Markdown ────────────────────────────────────────────────────────────────────────────────────
#
# Two readers take this text. data/scripts/md_to_pdf.py lays it out: a level-1 title,
# "**Label**: value" facts, tables, and one card for each heading that reads "[ID-1] — title". The
# report reader of the Workbench (parseReport in web/lib/reports.cjs) takes every heading outside a
# fence that starts with "[ID-1]" as a finding, and reads the fields of a finding from the starts of
# the lines below it, fences left out. Neither has an escape character, so text of the result is
# kept from making structure by where it stands: always on one line, after text of ours, or inside
# a fence that is longer than any run of tildes in it. It never starts a line outside a fence, so
# it is never a heading, a finding, a field or a row of a table.
#
# A third reader shows the saved report to everybody in the organization: the Findings page renders
# the Markdown as HTML. On one line, text can still be a link, an address that is linked by itself,
# HTML or emphasis. A sentence is therefore written as it is only when it is made of the characters
# our own sentences use, in an order that can be none of these. Any other text is written in a code
# span, where every reader shows it as it is and none reads it.
#
# What the reader checks in a finding is written the way it looks for it: where the finding is, as
# "- Location: `path`", the word Remediation, and a confidence it knows. The fingerprint is the one of
# the result, so the same finding of the same binary has the same one in every report.


def _line(value: object) -> str:
    return " ".join(str(value).split())


# What a sentence of ours is made of. None of these characters opens HTML, a link, a code span or an
# escape, and none is read as emphasis here: an underscore is, only as one of a pair around words.
_PLAIN = re.compile(r"[A-Za-z0-9 .,;:()'\"/+=%$#!?@_-]*")
# An address that a reader links by itself, and an underscore that could be one of such a pair.
_LINKED = re.compile(r"://[A-Za-z0-9]|www\.|[A-Za-z0-9._+-]@[A-Za-z0-9]", re.IGNORECASE)
_LOOSE = re.compile(r"(?<![A-Za-z0-9_])_+|_+(?![A-Za-z0-9_])")


def _prose(value: object) -> str:
    """A sentence: one line, written as it is when no reader can take any of it for a link, HTML or
    emphasis, and in a code span when one could."""
    text = _line(value)
    plain = _PLAIN.fullmatch(text) and not _LINKED.search(text) and len(_LOOSE.findall(text)) < 2
    return text if plain else _code(text)


def _code(value: object) -> str:
    """A name, a path or a detail, shown as it is: one line inside a code span."""
    text = _line(value).replace("`", "'")
    return f"`{text}`" if text else "-"


# A table is cut into cells before any code span in it is read, at each bar that an even number of
# backslashes precedes (the page that shows a report), or that no backslash precedes (the PDF). A bar
# of a text is therefore written with one backslash, and apart from any backslash of the text: after
# two backslashes the bar would end the cell, and the rest of the text would stand outside its span.
_BAR = re.compile(r"(\\*)\|")


def _row(*cells: str) -> str:
    return (
        "| "
        + " | ".join(
            _BAR.sub(lambda bar: f"{bar[1]} \\|" if bar[1] else "\\|", cell) or "-"
            for cell in cells
        )
        + " |"
    )


def _table(header: tuple[str, ...], rows: list[tuple[str, ...]]) -> list[str]:
    return [_row(*header), _row(*("---" for _ in header)), *(_row(*row) for row in rows), ""]


def _fence(value: str) -> list[str]:
    marker = "~" * max(4, 1 + max((len(run) for run in _TILDES.findall(value)), default=0))
    return [f"{marker}text", *value.split("\n"), marker, ""]


def _kind(subject: dict) -> str:
    parts = [
        _FORMAT_NAMES.get(subject["format"], "Unknown"),
        f"{subject['bits']}-bit" if subject["bits"] else "",
        subject["architecture"],
        subject["kind"],
    ]
    return ", ".join(part for part in parts if part)


def _tally(summary: dict) -> str:
    total = sum(summary.values())
    parts = [f"{count} {name.capitalize()}" for name, count in summary.items() if count]
    return f"{total} ({', '.join(parts)})" if parts else "0"


def _megabytes(count: int) -> str:
    return f"{count // (1024 * 1024)} MB"


def _card(number: int, item: dict) -> list[str]:
    lines = [
        f"## [BIN-{number:03d}] \u2014 {_prose(item['title'])}",
        "",
        f"**Severity**: {_prose(item['severity']).capitalize()}",
        f"**Confidence**: {checks.confidence(item['ruleId']).capitalize()}",
        f"**Location**: {_code(item['path'])}",
        f"**Rule**: {_code(item['ruleId'])}",
        f"**CWE**: {_prose(', '.join(item['cwe'])) or '-'}",
        f"**Fingerprint**: {_code(item['fingerprint'])}",
    ]
    package = item["package"]
    if package:
        lines.append(
            f"**Component**: {_code(' '.join(filter(None, (package['name'], package['version']))))}"
        )
    lines += [
        f"**Impact**: {_prose(item['impact'])}",
        "",
        "### Evidence",
        "",
        f"- Location: {_code(item['path'])}",
        "",
    ]
    if item["snippet"]:
        lines += _fence(item["snippet"])
    lines += [f"**Remediation**: {_prose(item['recommendation'])}"]
    if item["references"]:
        lines.append(f"**References**: {' '.join(map(_code, item['references']))}")
    return [*lines, ""]


def to_markdown(result: dict) -> str:
    """The report as Markdown that data/scripts/md_to_pdf.py lays out and the report reader of the
    Workbench reads: the findings it finds there are the cards written here, no more and no fewer."""
    return _markdown(normalised(result))


def _markdown(result: dict) -> str:
    subject, coverage, findings = result["subject"], result["coverage"], result["findings"]
    members, bounds = coverage["members"], coverage["limits"]
    lines = [
        f"# Binary analysis: {_prose(subject['name'])}",
        "",
        f"**File name**: {_code(subject['name'])}",
        f"**SHA-256**: {_code(subject['sha256'])}",
        f"**Size**: {subject['bytes']:,} bytes",
        f"**Format**: {_prose(_kind(subject))}",
        f"**Scanned at**: {_prose(result['observedAt']) or 'Not recorded'}",
        f"**Engine**: {_TOOL} {_prose(result['engine']['version'])}",
        f"**Status**: {'Complete' if result['status'] == 'completed' else 'Partial: see Coverage and limitations'}",
        f"**Findings**: {_tally(result['summary'])}",
        "",
        "## Summary",
        "",
        *_table(
            ("Severity", "Findings"),
            [(name.capitalize(), str(count)) for name, count in result["summary"].items()],
        ),
        "## Hardening",
        "",
    ]
    hardening = result["hardening"]
    if hardening:
        lines += _table(
            ("Check", "Result", "Where", "Detail"),
            [
                (
                    _prose(row["check"]),
                    _STATE_NAMES[row["state"]],
                    _code(row["path"]),
                    _code(row["detail"]),
                )
                for row in hardening[:MAX_PDF_HARDENING]
            ],
        )
        if len(hardening) > MAX_PDF_HARDENING:
            lines += [
                f"{len(hardening) - MAX_PDF_HARDENING} more rows are in the JSON and SARIF exports.",
                "",
            ]
    else:
        lines += ["No hardening check applied to this file.", ""]
    lines += ["## Findings", ""]
    if not findings:
        lines += ["No findings.", ""]
    for number, item in enumerate(findings[:MAX_PDF_FINDINGS], 1):
        lines += _card(number, item)
    if len(findings) > MAX_PDF_FINDINGS:
        lines += [
            "## More findings",
            "",
            f"{len(findings) - MAX_PDF_FINDINGS} more findings, the least severe, are in the JSON and "
            "SARIF exports.",
            "",
        ]
    lines += ["## Components", ""]
    if result["components"]:
        lines += _table(
            ("Component", "Version", "Where", "Evidence"),
            [
                (
                    _code(row["name"]),
                    _code(row["version"]),
                    _code(row["path"]),
                    _code(row["evidence"]),
                )
                for row in result["components"]
            ],
        )
    else:
        lines += ["No component version was recognised.", ""]
    lines += [
        "## Coverage and limitations",
        "",
        f"**Coverage**: {'Complete' if coverage['status'] == 'complete' else 'Partial'}",
        f"**Archive members**: {members['listed']} listed, {members['analysed']} analysed, "
        f"{members['skipped']} skipped",
        f"**Limits**: {_megabytes(bounds['maxBytes'])} for one binary, {bounds['maxMembers']} binaries "
        f"of one archive, {bounds['maxFindings']} findings",
        "",
        # A note names a member of the archive as the archive names it.
        *(f"- {_code(note)}" for note in coverage["limitations"]),
        "- The file was parsed and never run. A missing protection is something to review, not proof "
        "that the program can be attacked.",
        "- A signature is judged by its presence only. It is not verified.",
        "",
    ]
    return "\n".join(lines)


# ── PDF ─────────────────────────────────────────────────────────────────────────────────────────


def to_pdf(result: dict) -> bytes:
    """The report as a PDF. The bundled converter reads the Markdown on its standard input and
    answers on its standard output, so no file is written."""
    return _pdf(_markdown(normalised(result)))


def _pdf(markdown: str) -> bytes:
    python = sys.executable or ""
    if not os.path.isabs(python):
        raise BinaryError(NO_PDF)
    try:
        done = subprocess.run(
            [python, "-I", str(SCRIPT), "-", "-"],
            input=markdown.encode("utf-8"),
            capture_output=True,
            timeout=PDF_TIMEOUT_SECONDS,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise BinaryError(NO_PDF) from exc
    made = done.stdout
    if done.returncode != 0 or not made.startswith(b"%PDF-") or len(made) > MAX_PDF_BYTES:
        raise BinaryError(NO_PDF)
    return made


# ── One export ──────────────────────────────────────────────────────────────────────────────────


def export(result: object, format: str) -> dict:
    """{"contentType", "filename", "encoding": "base64", "body"} for json, sarif, markdown or pdf. The
    result is checked and rebuilt first, and the file name comes from the hash of the binary, never
    from its name."""
    if format not in FORMATS:
        raise BinaryError(NO_FORMAT)
    clean = normalised(result)
    if format == "json":
        body = (json.dumps(clean, indent=2) + "\n").encode("utf-8")
    elif format == "sarif":
        body = (json.dumps(_sarif(clean), indent=2) + "\n").encode("utf-8")
    elif format == "markdown":
        body = _markdown(clean).encode("utf-8")
    else:
        body = _pdf(_markdown(clean))
    content_type, extension = FORMATS[format]
    return {
        "contentType": content_type,
        "filename": f"threatlint-binary-{clean['subject']['sha256'][:12]}.{extension}",
        "encoding": "base64",
        "body": base64.b64encode(body).decode("ascii"),
    }
