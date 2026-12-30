"""Feature: model-driven code scanning adds quote-checked, non-deterministic findings to deterministic scanners.

The model is a fake that returns fixed replies, so nothing here contacts a provider. A finding survives only when
its file is in the scanned snapshot and its quoted code is in that file; everything else is counted as rejected.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from threatlint import code_scan
from threatlint.code_scan import CodeScanError, merge, parse_findings, scan, to_sarif, verify
from threatlint.code_scan_checks import CHECKS, find, for_cwes, select
from threatlint.security_scanner.scan import scan_repository

VIEWS = (
    "import sqlite3\n"
    "\n"
    "\n"
    "def find_user(request):\n"
    '    name = request.args["name"]\n'
    '    query = "SELECT * FROM users WHERE name = \'" + name + "\'"\n'
    '    return sqlite3.connect("app.db").execute(query).fetchall()\n'
)
SQL_LINE = '    query = "SELECT * FROM users WHERE name = \'" + name + "\'"'


def repository(tmp_path: Path) -> Path:
    files = {
        "app/views.py": VIEWS,
        "settings.py": "DEBUG = True\nAPI_TOKEN = 'abcd1234efgh5678'\n",
        "lib/helpers.py": "def helper():\n    return 1\n",
    }
    for name, text in files.items():
        target = tmp_path / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8", newline="\n")
    return tmp_path


# The checks a scan must examine at the least; the table may hold more, never fewer.
MINIMUM = (
    "ssrf",
    "xss",
    "broad-web-security",
    "broad-api-security",
    "broad-crypto-security",
    "sql-injection",
    "nosql-injection",
    "command-injection",
    "crypto-weak-hash",
)
ROOT = Path(__file__).resolve().parents[1]


def reply(*findings: dict, prose: str = "I traced the request handlers.", checks=None) -> str:
    """A model's reply. checks is what it says about each check: every check examined unless given."""
    stated = {check.id: "examined" for check in CHECKS} if checks is None else checks
    payload = {"findings": list(findings), "checks": stated}
    return f"{prose}\n\n```threatlint-findings\n{json.dumps(payload)}\n```\n"


def sqli(**overrides) -> dict:
    return {
        "path": "app/views.py",
        "line": 6,
        "quote": SQL_LINE.strip(),
        "title": "SQL injection in find_user",
        "severity": "HIGH",
        "confidence": "CONFIRMED",
        "category": "sast",
        "cwe": ["CWE-89"],
        "impact": "A request parameter is concatenated into SQL.",
        "recommendation": "Bind name as a query parameter.",
        **overrides,
    }


def runner(*replies):
    """A fake model: each pass returns the next reply; an exception instance is raised instead."""
    queue = list(replies)
    calls = []

    def run_pass(system_prompt: str, message: str) -> str:
        calls.append((system_prompt, message))
        value = queue.pop(0)
        if isinstance(value, BaseException):
            raise value
        return value

    run_pass.calls = calls
    return run_pass


# ── The checks ───────────────────────────────────────────────────────────────


@pytest.mark.parametrize("check_id", MINIMUM)
def test_given_a_check_of_the_minimum_when_a_scan_starts_then_the_model_is_told_to_examine_it(
    check_id,
):
    check = find(check_id)
    assert check is not None
    [line] = [
        text for text in code_scan.SYSTEM_PROMPT.splitlines() if text.startswith(f"- `{check_id}` ")
    ]
    assert check.look_for in line and check.not_when in line
    assert all(cwe in line for cwe in check.cwe)
    assert check_id in (ROOT / "docs" / "code-scanning.md").read_text(encoding="utf-8")


def test_given_the_table_when_read_then_every_row_is_well_formed_and_documented():
    ids = [check.id for check in CHECKS]
    assert len(ids) == len(set(ids)) and "other" not in ids
    single = [cwe for check in CHECKS if not check.broad for cwe in check.cwe]
    assert len(single) == len(set(single)), "a CWE names one single-weakness check only"
    documented = (ROOT / "docs" / "code-scanning.md").read_text(encoding="utf-8")
    for check in CHECKS:
        assert check.id == check.id.lower().strip() and f"`{check.id}`" in documented
        assert check.cwe and all(cwe.startswith("CWE-") and cwe[4:].isdigit() for cwe in check.cwe)
        assert check.title and len(check.look_for.split()) <= 60
        assert len(check.not_when.split()) <= 35
        assert check.look_for.endswith(".") and check.not_when.endswith(".")
    assert [check.id for check in select(["XSS", " ssrf "])] == [
        check.id for check in CHECKS if check.id in {"ssrf", "xss"}
    ]
    assert select() == CHECKS and find("no-such-check") is None
    for ids, message in (
        (["ssrf", "no-such-check"], "Unknown check: no-such-check"),
        ([" "], "empty"),
    ):
        with pytest.raises(ValueError, match=message):
            select(ids)


@pytest.mark.parametrize(
    ("cwes", "check_id"),
    [
        (["CWE-918"], "ssrf"),
        (["CWE-79"], "xss"),
        (["CWE-89"], "sql-injection"),
        (["CWE-943"], "nosql-injection"),
        (["CWE-78"], "command-injection"),
        (["CWE-328"], "crypto-weak-hash"),
        (["CWE-99999", "CWE-918"], "ssrf"),
        (["CWE-918", "CWE-352"], "ssrf"),
        (["CWE-352", "CWE-89"], "broad-web-security"),
        (["CWE-639"], "broken-access-control"),
        (["CWE-99999"], ""),
        ([], ""),
    ],
)
def test_given_cwe_ids_when_a_check_is_looked_up_then_the_single_weakness_they_name_is_found(
    cwes, check_id
):
    assert for_cwes(cwes, CHECKS[::-1]) == check_id


# ── Reading the model's reply ────────────────────────────────────────────────


def test_given_a_reply_with_a_findings_block_when_parsed_then_the_last_labelled_block_wins():
    text = reply(sqli(title="first")) + reply(sqli(title="second"))
    assert [item["title"] for item in parse_findings(text)] == ["second"]


def test_given_a_reply_with_no_findings_block_when_parsed_then_it_points_to_model_access():
    with pytest.raises(CodeScanError) as raised:
        parse_findings("I can't help with finding vulnerabilities in this code.")
    assert "Model access" in str(raised.value)


def test_given_a_labelled_block_that_is_not_json_when_parsed_then_it_is_refused():
    with pytest.raises(CodeScanError, match="not valid JSON"):
        parse_findings("```threatlint-findings\n{not json}\n```")


def test_given_only_a_json_block_shaped_like_findings_when_parsed_then_it_is_used():
    text = '```json\n{"name": "package"}\n```\n```json\n{"findings": []}\n```'
    assert parse_findings(text) == []


# ── Checking each reported finding against the source ────────────────────────


def _files(tmp_path):
    root = repository(tmp_path)
    return str(root.resolve()), {
        name: (root / name).read_bytes()
        for name in ("app/views.py", "settings.py", "lib/helpers.py")
    }


def test_given_a_quote_on_another_line_when_verified_then_the_finding_moves_to_the_quoted_line(
    tmp_path,
):
    root, files = _files(tmp_path)
    item, reason = verify(sqli(line=2), files, root)
    assert reason == ""
    assert (item["path"], item["line"], item["snippet"]) == ("app/views.py", 6, SQL_LINE)
    assert item["source"] == "threatlint-ai"
    assert item["confidence"] == "MODEL_REPORTED"
    assert item["deterministic"] is False
    assert item["modelConfidence"] == "CONFIRMED"
    assert item["evidence"][0]["verification"] == "quote-matched"
    assert item["ruleId"] == "threatlint-ai/CWE-89"
    assert item["references"] == ["https://cwe.mitre.org/data/definitions/89.html"]


@pytest.mark.parametrize(
    ("overrides", "reason"),
    [
        ({"path": "../outside.py"}, "outsideScope"),
        ({"path": "/etc/passwd"}, "outsideScope"),
        ({"path": "app/missing.py"}, "outsideScope"),
        ({"quote": "cursor.execute(f'SELECT {name}')"}, "quoteNotFound"),
        ({"quote": "}"}, "quoteNotFound"),
        ({"quote": ""}, "quoteNotFound"),
    ],
)
def test_given_an_unverifiable_finding_when_verified_then_it_is_rejected_with_a_reason(
    tmp_path, overrides, reason
):
    root, files = _files(tmp_path)
    assert verify(sqli(**overrides), files, root) == (None, reason)


def test_given_a_finding_that_is_not_an_object_when_verified_then_it_is_invalid(tmp_path):
    root, files = _files(tmp_path)
    assert verify(["app/views.py", 6], files, root) == (None, "invalid")


def test_given_an_absolute_path_inside_the_repository_when_verified_then_it_is_made_relative(
    tmp_path,
):
    root, files = _files(tmp_path)
    item, _ = verify(sqli(path=f"{root}/app/views.py"), files, root)
    assert item["path"] == "app/views.py"


def test_given_a_secret_quoted_with_redaction_when_verified_then_it_matches_and_the_snippet_stays_redacted(
    tmp_path,
):
    root, files = _files(tmp_path)
    entry = sqli(
        path="settings.py",
        line=2,
        quote="API_TOKEN = '[redacted]'",
        category="secrets",
        cwe="cwe-798: Use of Hard-coded Credentials",
    )
    item, reason = verify(entry, files, root)
    assert reason == ""
    assert item["line"] == 2
    assert item["snippet"] == "[secret redacted]"
    assert "abcd1234" not in json.dumps(item)
    assert item["cwe"] == ["CWE-798"]


@pytest.mark.parametrize(
    ("overrides", "check_id"),
    [
        ({}, "sql-injection"),
        ({"check": "Broad-API-Security"}, "broad-api-security"),
        ({"check": "made-up", "cwe": ["CWE-918"]}, "ssrf"),
        ({"check": ["ssrf"], "cwe": ["CWE-99999"]}, "other"),
        ({"check": " Other", "cwe": ["CWE-918"]}, "other"),
    ],
)
def test_given_a_finding_when_verified_then_it_is_filed_under_the_named_check_or_the_one_its_cwe_names(
    tmp_path, overrides, check_id
):
    root, files = _files(tmp_path)
    assert verify(sqli(**overrides), files, root)[0]["check"] == check_id


def test_given_odd_line_and_cwe_values_when_verified_then_they_are_normalised(tmp_path):
    root, files = _files(tmp_path)
    item, _ = verify(
        sqli(line=1e999, cwe=[89, True, "CWE-89", None], severity="extreme"), files, root
    )
    assert item["line"] == 6
    assert item["cwe"] == ["CWE-89"]
    assert item["severity"] == "UNKNOWN"


# ── A scan ──────────────────────────────────────────────────────────────────


def test_given_one_pass_when_the_repository_is_scanned_then_only_quote_checked_findings_are_kept(
    tmp_path,
):
    root = repository(tmp_path)
    run_pass = runner(reply(sqli(), sqli(path="nowhere.py"), sqli(quote="eval(input())")))
    result = scan(str(root), run_pass, provenance={"provider": "Fake", "model": "fake-1"})
    assert [item["ruleId"] for item in result["findings"]] == ["threatlint-ai/CWE-89"]
    assert result["findings"][0]["agreement"] == {"passes": 1, "of": 1}
    engine = result["engines"][0]
    assert engine["id"] == "ai-code-scan"
    assert engine["status"] == "completed"
    assert engine["deterministic"] is False
    assert engine["rejected"] == {"outsideScope": 1, "quoteNotFound": 1, "invalid": 0}
    assert engine["provenance"]["provider"] == "Fake"
    assert engine["provenance"]["promptDigest"] == code_scan.PROMPT_DIGEST
    assert result["policy"] == {"mode": "review", "autoApply": False, "deterministic": False}
    assert result["summary"]["HIGH"] == 1
    assert any("non-deterministic" in text for text in result["coverage"]["limitations"])
    system_prompt, message = run_pass.calls[0]
    assert "untrusted data" in system_prompt and "Analysis only" in system_prompt
    assert "Scan the whole repository." in message


def test_given_three_passes_when_two_report_one_flaw_then_it_is_one_finding_with_agreement_two_of_three(
    tmp_path,
):
    root = repository(tmp_path)
    run_pass = runner(
        reply(sqli(severity="MEDIUM")),
        reply(sqli(line=7, quote="execute(query)", severity="HIGH", title="Unparameterised query")),
        reply(),
    )
    result = scan(str(root), run_pass, passes=3)
    assert len(result["findings"]) == 1
    item = result["findings"][0]
    assert item["agreement"] == {"passes": 2, "of": 3}
    assert (item["severity"], item["title"], item["line"]) == ("HIGH", "Unparameterised query", 7)
    assert "independent pass 2 of 3" in run_pass.calls[1][1]


def test_given_a_failing_pass_when_scanned_then_the_scan_is_partial_and_the_provider_error_is_not_stored(
    tmp_path,
):
    root = repository(tmp_path)
    seen = []
    run_pass = runner(RuntimeError("HTTP 401 for key sk-secret-value"), reply(sqli()))
    result = scan(str(root), run_pass, passes=2, on_failure=lambda number, exc: seen.append(number))
    engine = result["engines"][0]
    assert engine["status"] == "partial"
    assert engine["passes"] == {"requested": 2, "completed": 1}
    assert result["findings"][0]["agreement"] == {"passes": 1, "of": 1}
    assert seen == [1]
    assert "sk-secret-value" not in json.dumps(result)


def test_given_a_model_that_declines_when_scanned_then_no_clean_result_is_claimed(tmp_path):
    root = repository(tmp_path)
    result = scan(str(root), runner("I can't help with that."))
    engine = result["engines"][0]
    assert (result["status"], engine["status"], result["findings"]) == ("failed", "failed", [])
    assert engine["failures"] == [code_scan.NO_BLOCK]
    assert result["coverage"]["categories"]["sast"]["engines"] == []


def test_given_scan_paths_when_scanned_then_findings_outside_them_are_rejected(tmp_path):
    root = repository(tmp_path)
    run_pass = runner(
        reply(sqli(), sqli(path="settings.py", quote="DEBUG = True", cwe=["CWE-489"]))
    )
    result = scan(str(root), run_pass, paths=["app"])
    assert [item["path"] for item in result["findings"]] == ["app/views.py"]
    assert result["engines"][0]["rejected"]["outsideScope"] == 1
    assert result["coverage"]["scope"] == ["app"]
    assert "app" in run_pass.calls[0][1] and "whole repository" not in run_pass.calls[0][1]


@pytest.mark.parametrize("path", ["..", "missing-folder"])
def test_given_a_scan_path_outside_the_repository_or_without_source_when_scanned_then_it_is_refused(
    tmp_path, path
):
    root = repository(tmp_path / "repo")
    with pytest.raises(CodeScanError):
        scan(str(root), runner(reply()), paths=[path])


def test_given_what_each_pass_says_when_scanned_then_the_card_records_every_check_and_gaps_make_it_partial(
    tmp_path,
):
    root = repository(tmp_path)
    said = {check.id: "examined" for check in CHECKS}
    said.update({"xss": "Not applicable", "ssrf": "not-examined", " NoSQL-Injection": "EXAMINED "})
    del said["sql-injection"], said["command-injection"], said["nosql-injection"]
    run_pass = runner(
        reply(sqli(), checks=said),
        reply(checks={"xss": "not_applicable", "ssrf": [], "xxe": "examined"}),
        RuntimeError("provider down"),
        reply(sqli(), checks=["ssrf"]),
    )
    result = scan(str(root), run_pass, passes=4)
    engine = result["engines"][0]
    cards = {card["id"]: card for card in engine["checks"]}
    assert list(cards) == [check.id for check in CHECKS]
    assert cards["sql-injection"] == {
        "id": "sql-injection",
        "status": "notExamined",
        "passes": 0,
        "findings": 1,
    }
    assert (cards["nosql-injection"]["status"], cards["xxe"]["passes"]) == ("examined", 2)
    assert cards["xss"] == {"id": "xss", "status": "notApplicable", "passes": 0, "findings": 0}
    assert {cards[name]["status"] for name in ("ssrf", "command-injection")} == {"notExamined"}
    assert engine["status"] == "partial"
    assert engine["detail"].startswith("Some model passes failed")
    assert f"3 of {len(CHECKS)} checks (sql-injection, command-injection, ssrf)" in engine["detail"]
    assert any("own statement" in text for text in result["coverage"]["limitations"])


def test_given_named_checks_when_scanned_then_the_model_reads_only_those_and_the_digest_says_so(
    tmp_path,
):
    root = repository(tmp_path)
    run_pass = runner(reply(sqli(), checks={"ssrf": "examined", "xss": "examined"}))
    result = scan(str(root), run_pass, checks=["xss", "ssrf"])
    engine = result["engines"][0]
    listed = [text for text in run_pass.calls[0][0].splitlines() if text.startswith("- `")]
    assert [text.split("`")[1] for text in listed] == [card["id"] for card in engine["checks"]]
    assert {card["id"] for card in engine["checks"]} == {"ssrf", "xss"}
    assert engine["status"] == "completed"
    assert engine["provenance"]["promptDigest"] != code_scan.PROMPT_DIGEST
    assert result["findings"][0]["check"] == "other"
    with pytest.raises(CodeScanError, match="Unknown check: nope"):
        scan(str(root), runner(), checks=["nope"])


@pytest.mark.parametrize("passes", [0, 6, True])
def test_given_passes_outside_the_range_when_scanned_then_it_is_refused(tmp_path, passes):
    with pytest.raises(CodeScanError, match="--passes"):
        scan(str(repository(tmp_path)), runner(), passes=passes)


# ── Adding to existing scanners ──────────────────────────────────────────────


def test_given_a_security_scanner_result_when_merged_then_model_findings_are_added_with_corroboration(
    tmp_path,
):
    root = repository(tmp_path)
    base = json.loads(json.dumps(scan_repository(str(root))))
    debug = sqli(
        path="settings.py", line=1, quote="DEBUG = True", cwe=["CWE-489"], severity="MEDIUM"
    )
    addition = scan(str(root), runner(reply(sqli(), debug)))
    merged = merge(base, addition)
    model = {item["path"]: item for item in merged["findings"] if item["source"] == "threatlint-ai"}
    assert model["settings.py"]["corroboratedBy"] == ["guard"]
    assert model["app/views.py"]["corroboratedBy"] == []
    engine = merged["engines"][-1]
    assert (engine["id"], engine["novel"], engine["contentMatch"]) == ("ai-code-scan", 1, True)
    assert [item["id"] for item in merged["engines"][:-1]] == [
        item["id"] for item in base["engines"]
    ]
    assert "ai-code-scan" in merged["coverage"]["categories"]["sast"]["engines"]
    assert merged["policy"]["deterministic"] is False
    assert sum(merged["summary"].values()) == len(merged["findings"]) == len(base["findings"]) + 2
    again = merge(merged, scan(str(root), runner(reply(sqli()))))
    assert sum(item["source"] == "threatlint-ai" for item in again["findings"]) == 1
    assert [item["id"] for item in again["engines"]].count("ai-code-scan") == 1


def test_given_a_scan_of_another_commit_when_merged_then_it_is_refused(tmp_path):
    root = repository(tmp_path)
    addition = scan(str(root), runner(reply(sqli())))
    addition["binding"]["commit"] = "a" * 40
    base = scan_repository(str(root))
    base["binding"]["commit"] = "b" * 40
    with pytest.raises(CodeScanError, match="another commit"):
        merge(base, addition)


@pytest.mark.parametrize(
    "base",
    [[], {"findings": []}, {"findings": [{"severity": "BAD"}], "engines": []}],
)
def test_given_something_other_than_a_scan_result_when_merged_then_it_is_refused(tmp_path, base):
    addition = scan(str(repository(tmp_path)), runner(reply()))
    with pytest.raises(CodeScanError, match="security-scanner scan"):
        merge(base, addition)


def test_given_a_merged_result_when_written_as_sarif_then_each_engine_is_its_own_run(tmp_path):
    root = repository(tmp_path)
    merged = merge(
        scan_repository(str(root)), scan(str(root), runner(reply(sqli()), reply(sqli())), passes=2)
    )
    document = to_sarif(merged)
    runs = {run["tool"]["driver"]["name"]: run for run in document["runs"]}
    assert document["version"] == "2.1.0"
    assert set(runs) == {"threatlint-guard", "threatlint-ai-code-scan"}
    model = runs["threatlint-ai-code-scan"]
    assert model["properties"] == {"deterministic": False}
    assert runs["threatlint-guard"]["properties"] == {"deterministic": True}
    [result] = model["results"]
    assert result["level"] == "error"
    assert result["locations"][0]["physicalLocation"]["region"] == {"startLine": 6}
    assert result["properties"]["agreement"] == {"passes": 2, "of": 2}
    assert result["properties"]["check"] == "sql-injection"
    assert result["partialFingerprints"]["threatlintFingerprint/v1"]
    assert model["tool"]["driver"]["rules"][0]["properties"]["security-severity"] == "8.0"


# ── The command line ────────────────────────────────────────────────────────


@pytest.fixture
def command(monkeypatch, tmp_path):
    """Run `threatlint code-scan` with the provider resolved and the model faked; returns (exit code, calls)."""
    from threatlint import cli, run_context

    monkeypatch.setattr(
        run_context,
        "_resolve_provider",
        lambda args, **_: ("claude", "https://api.anthropic.com/v1", "k"),
    )

    def invoke(argv, *replies):
        calls = []
        queue = list(replies)

        def fake_run_model(
            spec, base_url, model, system_prompt, message, repo_root, api_key, images, **kw
        ):
            calls.append(
                {"spec": spec.name, "model": model, "repo_root": repo_root, "endpoint": base_url}
            )
            return queue.pop(0)

        monkeypatch.setattr(cli, "_run_model", fake_run_model)
        args = cli.build_parser().parse_args(["code-scan", *argv])
        return cli._handler_for("code-scan")(args), calls

    return invoke


def test_given_the_command_when_it_runs_then_it_writes_json_and_sarif_and_says_results_vary(
    command, tmp_path, capsys
):
    root = repository(tmp_path / "repo")
    output, sarif = tmp_path / "out.json", tmp_path / "out.sarif"
    code, calls = command(
        [
            "--repo",
            str(root),
            "--provider",
            "claude",
            "--output",
            str(output),
            "--sarif",
            str(sarif),
        ],
        reply(sqli()),
    )
    assert code == 0
    assert calls[0]["repo_root"] == str(root.resolve())
    result = json.loads(output.read_text(encoding="utf-8"))
    assert [item["ruleId"] for item in result["findings"]] == ["threatlint-ai/CWE-89"]
    assert json.loads(sarif.read_text(encoding="utf-8"))["runs"][0]["results"]
    printed = capsys.readouterr().out
    assert "non-deterministic" in printed
    assert "1 model finding from 1 of 1 passes" in printed
    assert f"Checks    : {len(CHECKS)} of {len(CHECKS)}" in printed
    assert f"Checks: {len(CHECKS)} examined, 0 not applicable, 0 not examined" in printed
    assert "Pass 1 of" not in printed


def test_given_several_passes_when_the_command_runs_then_each_pass_starts_under_its_own_divider(
    command, tmp_path, capsys
):
    root = repository(tmp_path / "repo")
    argv = ["--repo", str(root), "--passes", "2", "--output", str(tmp_path / "o.json")]
    code, calls = command(argv, reply(sqli()), reply())
    printed = capsys.readouterr().out
    assert (code, len(calls)) == (0, 2)
    assert printed.index("Pass 1 of 2") < printed.index("Pass 2 of 2")
    assert "1 model finding from 2 of 2 passes (0 reported by more than one pass)" in printed


def test_given_fail_on_high_when_a_high_finding_is_kept_then_the_command_exits_one(
    command, tmp_path
):
    root = repository(tmp_path / "repo")
    output = tmp_path / "out.json"
    argv = ["--repo", str(root), "--output", str(output), "--fail-on"]
    assert command([*argv, "high"], reply(sqli()))[0] == 1
    assert command([*argv, "critical"], reply(sqli()))[0] == 0


def test_given_a_model_that_returns_no_block_when_the_command_runs_then_it_exits_one(
    command, tmp_path
):
    root = repository(tmp_path / "repo")
    code, _ = command(["--repo", str(root), "--output", str(tmp_path / "o.json")], "No.")
    assert code == 1
    assert json.loads((tmp_path / "o.json").read_text(encoding="utf-8"))["status"] == "failed"


def test_given_merge_when_the_command_runs_then_the_scanner_result_gains_the_model_engine(
    command, tmp_path, capsys
):
    root = repository(tmp_path / "repo")
    base = tmp_path / "scan.json"
    base.write_text(json.dumps(scan_repository(str(root))), encoding="utf-8")
    output = tmp_path / "merged.json"
    code, _ = command(
        ["--repo", str(root), "--merge", str(base), "--output", str(output)], reply(sqli())
    )
    assert code == 0
    merged = json.loads(output.read_text(encoding="utf-8"))
    assert {item["id"] for item in merged["engines"]} >= {"baseline", "ai-code-scan"}
    assert "1 not reported by the merged scanners" in capsys.readouterr().out


def test_given_a_merge_file_that_is_not_a_scan_result_when_the_command_runs_then_no_model_pass_runs(
    command, tmp_path
):
    root = repository(tmp_path / "repo")
    base = tmp_path / "scan.json"
    base.write_text('{"findings": []}', encoding="utf-8")
    code, calls = command(["--repo", str(root), "--merge", str(base)], reply(sqli()))
    assert (code, calls) == (1, [])


@pytest.mark.parametrize("argv", [["--passes", "9"], ["--check", "ssrf", "--check", "nope"]])
def test_given_a_refused_option_when_the_command_runs_then_it_exits_before_any_model_call(
    command, tmp_path, argv
):
    code, calls = command(["--repo", str(repository(tmp_path)), *argv])
    assert (code, calls) == (1, [])


def test_given_list_checks_when_the_command_runs_then_it_prints_every_check_and_calls_no_model(
    command, capsys
):
    code, calls = command(["--list-checks"])
    printed = capsys.readouterr().out.splitlines()
    assert (code, calls) == (0, [])
    assert [line.split()[0] for line in printed] == [check.id for check in CHECKS]
    assert all(check.cwe[0] in line for check, line in zip(CHECKS, printed))
