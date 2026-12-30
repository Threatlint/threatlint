"""Feature: `threatlint binary-scan` analyses one binary and exports a result, for a person and for the Workbench.

`scan --file` reads the person's own file and leaves it alone. `scan --stdin` and `export` are the service
forms: the binary itself or one JSON object in, one JSON document out, and one plain sentence as JSON on
standard error with exit code 1 when it cannot be done. No error repeats anything that was sent.
"""

from __future__ import annotations

import base64
import hashlib
import io
import json
import os
import re
import signal
import sys
import types
import zipfile
from pathlib import Path

import pytest

from helpers import binaries
from helpers.cli import main
from threatlint.binary_scan import cli as binary_cli
from threatlint.binary_scan import export, limits, scan

WEAK = binaries.elf(nx=False, canary=False, relro="none")  # HIGH and MEDIUM findings, none CRITICAL
HARDENED = binaries.elf()
MARK = "testmarker-in-the-request"  # must never come back in an error
# What one analysis prints and the report written of it, as the Workbench's tests read them in place of
# a Python they never start (web/tests/binary-scan-tickets.test.cjs). Regenerate after a deliberate
# change of the result or the report, and review the diff:
#     THREATLINT_UPDATE_GOLDEN=1 python -m pytest tests/test_binary_scan_cli.py
SHARED = Path(__file__).resolve().parents[1] / "web" / "tests" / "fixtures" / "binary-scan"
# Made-up values, written in two parts so that no scanner reads this file as holding a secret.
SHARED_SECRETS = ("AKIA" + "TESTTESTTESTTEST", "test" + "PassWord91")


class Counted:
    """Standard input that records how much each read asked for; bytes are read from its buffer."""

    def __init__(self, sent: str | bytes):
        self.asked = []
        self.buffer = self
        self._sent = io.BytesIO(sent) if isinstance(sent, bytes) else io.StringIO(sent)

    def read(self, size=-1):
        self.asked.append(size)
        return self._sent.read(size)


def memory(monkeypatch, soft, hard, refuse=None):
    """A stand-in for the resource module, present on every system; the limits that were set."""
    calls = []

    def setrlimit(which, pair):
        if refuse:
            raise refuse
        calls.append((which, pair))

    fake = types.SimpleNamespace(
        RLIMIT_AS=9, RLIM_INFINITY=-1, getrlimit=lambda which: (soft, hard), setrlimit=setrlimit
    )
    monkeypatch.setitem(sys.modules, "resource", fake)
    return calls


@pytest.fixture
def run(monkeypatch, capsys):
    """Run `threatlint binary-scan ...` with the given standard input; (exit code, stdout, stderr).

    The limits are a stand-in: a real one would stay on this process and on every test after it."""
    from threatlint import cli

    memory(monkeypatch, -1, -1)

    def invoke(*argv, stdin: str | bytes | Counted = ""):
        monkeypatch.setattr(sys, "stdin", stdin if isinstance(stdin, Counted) else Counted(stdin))
        code = main(cli, monkeypatch, ["binary-scan", *argv])
        captured = capsys.readouterr()
        return code, captured.out, captured.err

    return invoke


def said(stderr: str) -> str:
    """The sentence of an error: standard error is exactly one JSON object with one key."""
    payload = json.loads(stderr)
    assert list(payload) == ["error"]
    return payload["error"]


# ── scan --file ──────────────────────────────────────────────────────────────────────────────────


def test_given_a_file_when_scanned_then_one_json_envelope_is_printed_and_the_file_is_left_alone(
    run, tmp_path
):
    path = tmp_path / "server"
    path.write_bytes(WEAK)
    code, out, err = run("scan", "--file", str(path))
    result = json.loads(out)
    assert (code, err, out.count("\n")) == (0, "", 1)
    assert (result["kind"], result["subject"]["name"]) == ("binary-scan", "server")
    assert result["subject"]["sha256"] == hashlib.sha256(WEAK).hexdigest()
    assert path.read_bytes() == WEAK and list(tmp_path.iterdir()) == [path]


def test_given_the_sarif_format_when_scanned_then_sarif_is_printed_in_place_of_the_envelope(
    run, tmp_path
):
    path = tmp_path / "server"
    path.write_bytes(WEAK)
    code, out, _err = run("scan", "--file", str(path), "--format", "sarif")
    document = json.loads(out)
    assert code == 0 and document["version"] == "2.1.0"
    assert document["runs"][0]["tool"]["driver"]["name"] == "Threatlint binary analysis"


def test_given_output_files_when_scanned_then_the_document_and_the_pdf_are_written_and_nothing_is_printed(
    run, tmp_path, monkeypatch
):
    monkeypatch.setattr(export, "_pdf", lambda markdown: b"%PDF-1.4 " + markdown[:17].encode())
    path, out_file, pdf_file = tmp_path / "server", tmp_path / "out.sarif", tmp_path / "out.pdf"
    path.write_bytes(WEAK)
    code, out, err = run(
        "scan", "--file", str(path), "--format", "sarif", "--output", str(out_file), "--pdf", str(pdf_file)
    )  # fmt: skip
    assert (code, out) == (0, "")
    assert json.loads(out_file.read_text(encoding="utf-8"))["version"] == "2.1.0"
    assert pdf_file.read_bytes() == b"%PDF-1.4 # Binary analysis"
    assert err.splitlines() == [f"binary-scan: wrote {out_file}", f"binary-scan: wrote {pdf_file}"]


@pytest.mark.parametrize(
    "data, threshold, code",
    [
        (WEAK, "critical", 0),
        (WEAK, "high", 2),
        (WEAK, "medium", 2),
        (WEAK, "low", 2),
        (HARDENED, "low", 0),
        (WEAK, None, 0),
    ],
)
def test_given_a_fail_on_severity_when_a_finding_meets_it_then_the_exit_code_is_2_and_the_result_is_still_printed(
    run, tmp_path, data, threshold, code
):
    path = tmp_path / "server"
    path.write_bytes(data)
    flags = ["--fail-on", threshold] if threshold else []
    exit_code, out, err = run("scan", "--file", str(path), *flags)
    assert (exit_code, err) == (code, "")
    assert json.loads(out)["kind"] == "binary-scan"


@pytest.mark.parametrize(
    "make, sentence",
    [
        (lambda folder: folder / "missing", "This file cannot be read."),
        (lambda folder: folder, None),  # a folder: which sentence depends on the system
        (lambda folder: _written(folder / "empty", b""), "This file is empty."),
        (
            lambda folder: _written(folder / "notes.txt", MARK.encode()),
            "This file is not an ELF, PE, Mach-O or ZIP-based binary.",
        ),
        (lambda folder: _written(folder / "cut", WEAK[:20]), None),
    ],
    ids=["missing", "folder", "empty", "text", "cut-short"],
)
def test_given_a_file_that_cannot_be_analysed_when_scanned_then_one_sentence_is_the_error_and_the_exit_code_is_1(
    run, tmp_path, make, sentence
):
    code, out, err = run("scan", "--file", str(make(tmp_path)))
    assert (code, out) == (1, "")
    assert sentence is None or said(err) == sentence
    assert MARK not in err and str(tmp_path) not in said(err)


def _written(path, content):
    path.write_bytes(content)
    return path


@pytest.mark.parametrize(
    "argv",
    [
        ["scan"],
        ["scan", "--file", "a", "--stdin"],
        ["scan", "--stdin", "--format", "pdf"],
        ["scan", "--stdin", "--fail-on", "none"],
        ["scan", "--stdin", "--name"],
        ["export"],
        ["export", "--format", "html"],
    ],
    ids=" ".join,
)
def test_given_a_command_line_outside_the_agreed_forms_when_parsed_then_it_is_refused_before_anything_runs(
    run, monkeypatch, argv
):
    monkeypatch.setattr(binary_cli, "cmd_binary_scan", None)  # never reached
    code, out, err = run(*argv)
    assert (code, out) == (2, "") and "usage:" in err


# ── scan --stdin ─────────────────────────────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "name, shown",
    [(["--name", "../up/ser ver<1>.bin"], "ser ver_1_.bin"), ([], "binary")],
    ids=["named", "not-named"],
)
def test_given_a_binary_as_it_is_on_standard_input_when_scanned_then_the_envelope_names_it_safely(
    run, name, shown
):
    code, out, err = run("scan", "--stdin", *name, stdin=WEAK)
    result = json.loads(out)
    assert (code, err) == (0, "")
    assert result["subject"]["name"] == shown
    assert result["subject"]["sha256"] == hashlib.sha256(WEAK).hexdigest()


@pytest.mark.parametrize(
    "stdin, sentence",
    [
        (b"", "This file is empty."),
        (MARK.encode(), scan.NOT_A_BINARY),
        # The form of the first build: a binary is no longer sent as base64 inside JSON.
        (json.dumps({"name": MARK, "content": base64.b64encode(WEAK).decode()}).encode(), scan.NOT_A_BINARY),
    ],
    ids=["nothing", "not-a-binary", "base64-in-json"],
)  # fmt: skip
def test_given_bytes_that_are_no_binary_when_scanned_then_one_sentence_is_the_error_and_nothing_sent_is_repeated(
    run, stdin, sentence
):
    code, out, err = run("scan", "--stdin", "--name", MARK, stdin=stdin)
    assert (code, out) == (1, "")
    assert said(err) == sentence
    assert MARK not in err


def test_given_a_name_for_a_file_on_disk_when_scanned_then_it_is_refused_and_the_file_is_not_read(
    run, tmp_path
):
    code, out, err = run("scan", "--file", str(tmp_path / "missing"), "--name", MARK)
    assert (code, out, said(err)) == (1, "", binary_cli.NO_NAME)


@pytest.mark.parametrize("extra, code", [(0, 0), (1, 1)], ids=["at-the-limit", "one-over"])
def test_given_a_binary_at_or_over_the_limit_when_read_then_one_read_takes_at_most_one_byte_more_than_the_limit(
    run, monkeypatch, extra, code
):
    monkeypatch.setattr(limits, "MAX_BINARY_BYTES", len(HARDENED) + 8)
    stdin = Counted(HARDENED + bytes(8 + extra))
    exit_code, out, err = run("scan", "--stdin", stdin=stdin)
    assert stdin.asked == [len(HARDENED) + 9]
    assert exit_code == code
    if code:
        assert out == "" and said(err) == "This file is larger than 0 MB, the limit for one binary."
    else:
        assert json.loads(out)["subject"]["bytes"] == len(HARDENED) + 8


def test_given_the_real_limit_when_a_binary_is_read_then_one_byte_more_than_100_mb_is_asked_for(
    run,
):
    stdin = Counted(b"")
    run("scan", "--stdin", stdin=stdin)
    assert limits.MAX_BINARY_BYTES == 100 * 1024 * 1024
    assert stdin.asked == [100 * 1024 * 1024 + 1]


# ── Its own memory limit, cancelling and failures ────────────────────────────────────────────────


GIB = 1024**3


@pytest.mark.parametrize(
    "soft, hard, limit",
    [
        (-1, -1, (binary_cli.MEMORY_LIMIT_BYTES, -1)),
        (8 * GIB, -1, (binary_cli.MEMORY_LIMIT_BYTES, -1)),
        (-1, GIB, (GIB, GIB)),
        (GIB, 2 * GIB, None),
        (binary_cli.MEMORY_LIMIT_BYTES, -1, None),
    ],
    ids=["no-limit", "a-higher-limit", "a-lower-ceiling", "a-lower-limit", "the-same-limit"],
)
def test_given_service_mode_when_a_scan_starts_then_the_process_lowers_its_own_memory_limit_and_never_raises_it(
    run, monkeypatch, soft, hard, limit
):
    calls = memory(monkeypatch, soft, hard)
    code, _out, _err = run("scan", "--stdin", stdin=HARDENED)
    assert code == 0
    assert calls == ([(9, limit)] if limit else [])
    assert binary_cli.MEMORY_LIMIT_BYTES == 1024 * 1024 * 1024


@pytest.mark.parametrize("refuse", [ValueError("not allowed"), OSError("not supported")])
def test_given_a_system_that_refuses_the_memory_limit_when_a_scan_starts_then_it_runs_without_one(
    run, monkeypatch, refuse
):
    memory(monkeypatch, -1, -1, refuse)
    assert run("scan", "--stdin", stdin=HARDENED)[0] == 0


def test_given_a_system_without_such_a_limit_when_a_scan_starts_then_it_runs_without_one(
    run, monkeypatch
):
    monkeypatch.setitem(sys.modules, "resource", None)  # importing it now fails, as on Windows
    assert run("scan", "--stdin", stdin=HARDENED)[0] == 0


def test_given_a_person_scanning_their_own_file_or_an_export_when_it_runs_then_the_memory_limit_is_left_alone(
    run, monkeypatch, tmp_path
):
    calls = memory(monkeypatch, -1, -1)
    path = _written(tmp_path / "server", HARDENED)
    code, out, _err = run("scan", "--file", str(path))
    assert run("export", "--format", "json", stdin=json.dumps({"result": json.loads(out)}))[0] == 0
    assert code == 0 and calls == []


def test_given_a_stop_signal_during_a_scan_when_it_arrives_then_the_scan_ends_as_cancelled_and_the_handler_is_put_back(
    run, monkeypatch
):
    before = signal.getsignal(signal.SIGTERM)

    def interrupted(_data, _name):
        signal.getsignal(signal.SIGTERM)(signal.SIGTERM, None)

    monkeypatch.setattr(scan, "scan_bytes", interrupted)
    code, out, err = run("scan", "--stdin", stdin=HARDENED)
    assert (code, out) == (1, "")
    assert said(err) == "The binary analysis was cancelled."
    assert signal.getsignal(signal.SIGTERM) is before


@pytest.mark.parametrize(
    "error, sentence",
    [
        (MemoryError(MARK), binary_cli.NO_MEMORY),
        (KeyError(MARK), binary_cli.FAILED),
        (TypeError(MARK), binary_cli.FAILED),
        (ValueError(MARK), binary_cli.FAILED),
        (OSError(MARK), binary_cli.FAILED),
        (RecursionError(MARK), binary_cli.FAILED),
    ],
    ids=lambda value: type(value).__name__ if isinstance(value, Exception) else "",
)
def test_given_an_error_nobody_foresaw_when_a_scan_fails_then_a_fixed_sentence_is_the_error(
    run, monkeypatch, error, sentence
):
    def broken(_data, _name):
        raise error

    monkeypatch.setattr(scan, "scan_bytes", broken)
    code, out, err = run("scan", "--stdin", stdin=HARDENED)
    assert (code, out) == (1, "")
    assert said(err) == sentence and MARK not in err


# ── export ───────────────────────────────────────────────────────────────────────────────────────


@pytest.fixture(scope="module")
def result() -> dict:
    return scan.scan_bytes(WEAK, "server")


@pytest.mark.parametrize("format", ["json", "sarif", "markdown", "pdf"])
def test_given_a_result_on_standard_input_when_exported_then_the_download_is_printed_as_one_json_document(
    run, monkeypatch, result, format
):
    monkeypatch.setattr(export, "_pdf", lambda _markdown: b"%PDF-1.4 made")
    code, out, err = run("export", "--format", format, stdin=json.dumps({"result": result}))
    assert (code, err, out.count("\n")) == (0, "", 1)
    assert json.loads(out) == export.export(result, format)


@pytest.mark.parametrize(
    "stdin, sentence",
    [
        (MARK, binary_cli.NO_REQUEST),
        (json.dumps([MARK]), binary_cli.NO_REQUEST),
        (json.dumps({"scan": MARK}), binary_cli.NO_RESULT),
        (json.dumps({"result": MARK}), export.NOT_A_RESULT),
        (json.dumps({"result": {"kind": "security-scan", "note": MARK}}), export.NOT_A_RESULT),
    ],
    ids=["no-json", "a-list", "no-result", "result-not-an-object", "another-kind"],
)
def test_given_a_request_that_holds_no_binary_result_when_exported_then_one_sentence_is_the_error(
    run, stdin, sentence
):
    code, out, err = run("export", "--format", "json", stdin=stdin)
    assert (code, out) == (1, "")
    assert said(err) == sentence and MARK not in err


def test_given_a_result_larger_than_the_cap_when_exported_then_it_is_refused_after_one_bounded_read(
    run, monkeypatch, result
):
    monkeypatch.setattr(export, "MAX_RESULT_CHARS", 100)
    stdin = Counted(json.dumps({"result": result}))
    code, out, err = run("export", "--format", "sarif", stdin=stdin)
    assert (code, out, stdin.asked) == (1, "", [100 + 4096 + 1])
    assert said(err) == binary_cli.TOO_LARGE_RESULT


def test_given_a_pdf_that_cannot_be_made_when_exported_then_the_error_says_so(
    run, monkeypatch, result
):
    def broken(_markdown):
        raise scan.BinaryError(export.NO_PDF)

    monkeypatch.setattr(export, "_pdf", broken)
    code, out, err = run("export", "--format", "pdf", stdin=json.dumps({"result": result}))
    assert (code, out, said(err)) == (1, "", "The PDF could not be made.")


# ── the two service forms together, as the Workbench uses them ──────────────────────────────────


def test_given_an_upload_when_scanned_and_then_exported_in_every_format_then_each_download_decodes(
    run,
):
    """End to end, with nothing stood in: the bytes go in as they are, the envelope of `scan --stdin`
    goes back into `export` the way web/lib/binary-scan.cjs sends it (parsed, written again without
    ASCII escapes, one line break after it), and what comes back passes the checks that module makes
    before it answers a download."""
    code, out, err = run("scan", "--stdin", "--name", "server.bin", stdin=WEAK)
    envelope = json.loads(out)
    assert (code, err) == (0, "")
    assert (envelope["kind"], envelope["schemaVersion"]) == ("binary-scan", 1)
    assert envelope["status"] in {"completed", "partial"} and envelope["findings"]
    digest = hashlib.sha256(WEAK).hexdigest()
    assert envelope["subject"]["sha256"] == digest
    assert all(re.fullmatch(r"[0-9a-f]{24}", finding["id"]) for finding in envelope["findings"])

    request = json.dumps({"result": envelope}, ensure_ascii=False) + "\n"
    bodies = {}
    for format, (content_type, extension) in export.FORMATS.items():
        code, out, err = run("export", "--format", format, stdin=request)
        made = json.loads(out)
        assert (code, err, out.count("\n")) == (0, "", 1)
        assert list(made) == ["contentType", "filename", "encoding", "body"]
        assert (made["contentType"], made["encoding"]) == (content_type, "base64")
        assert made["filename"] == f"threatlint-binary-{digest[:12]}.{extension}"
        bodies[format] = base64.b64decode(made["body"], validate=True)

    assert bodies["json"][:1] == b"{" and json.loads(bodies["json"]) == envelope
    sarif = json.loads(bodies["sarif"])
    assert bodies["sarif"][:1] == b"{" and sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) == len(envelope["findings"])
    assert bodies["markdown"].decode("utf-8") == export.to_markdown(envelope)
    assert bodies["pdf"].startswith(b"%PDF-") and b"%%EOF" in bodies["pdf"][-1024:]


def test_given_the_binary_of_the_shared_fixture_when_scanned_and_written_as_a_report_then_both_are_what_the_workbench_tests_read(
    run,
):
    """The two files stand for this CLI in the Workbench's tests: a package with one weak library that
    holds an old component, a key and an address with a password. Only the time and the version are
    pinned; a stored ZIP has the same bytes with every zlib."""
    update = (
        os.environ.get("THREATLINT_UPDATE_GOLDEN") == "1"
    )  # read before the environment is cleaned
    key, password = SHARED_SECRETS
    payload = (
        f"OpenSSL 1.0.2k  26 Jan 2017\x00{key}\x00ftp://testuser:{password}@files.example/drop\x00"
        "http://plain.example/a\x00"
    ).encode()
    library = binaries.elf(nx=False, canary=False, relro="none", payload=payload)
    package = binaries.archive([("lib/libweak.so", library)], method=zipfile.ZIP_STORED)

    code, out, err = run("scan", "--stdin", "--name", "app.apk", stdin=package)
    assert (code, err) == (0, "")
    result = json.loads(out)
    result["observedAt"] = "2026-01-01T00:00:00Z"
    result["engine"]["version"] = "0.0.0"
    code, out, err = run("export", "--format", "markdown", stdin=json.dumps({"result": result}))
    assert (code, err) == (0, "")
    made = {
        "result.json": json.dumps(result, indent=2) + "\n",
        "report.md": base64.b64decode(json.loads(out)["body"], validate=True).decode("utf-8"),
    }
    for secret in SHARED_SECRETS:
        assert all(secret not in text for text in made.values())
    if update:
        SHARED.mkdir(exist_ok=True)
        for name, text in made.items():
            (SHARED / name).write_text(text, encoding="utf-8", newline="\n")
        pytest.skip(f"Fixtures rewritten: {SHARED.name}")
    kept = {name: (SHARED / name).read_bytes().decode("utf-8") for name in made}
    assert made == kept, (
        "The result or the report of a binary analysis changed. If that is intended, regenerate the "
        "fixtures with THREATLINT_UPDATE_GOLDEN=1 and review the diff."
    )
