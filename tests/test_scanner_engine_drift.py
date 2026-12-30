"""Feature: the Workbench's copies of the scanner engine ids match the Python registry.

The engine registry (security_scanner.engines.ENGINE_IDS) is the gate in Python. The Workbench keeps
its own literal copies: the HTTP validator, the published MCP schema enum, the browser's engine list
and the scan form's checkboxes. This read-only test names each copy that disagrees. When one of
those files is restructured, update its pattern here in the same commit. The Python gate itself is
checked by behaviour: scan_repository refuses an unknown name and accepts every registered id.

The checks of the model code scan (code_scan_checks.CHECKS) have two copies of the same kind: the
HTTP validator's list of ids and the number in the label of the scan form.
"""

import re
from pathlib import Path

import pytest

from threatlint.code_scan_checks import CHECKS
from threatlint.security_scanner import engines
from threatlint.security_scanner.scan import scan_repository

ROOT = Path(__file__).resolve().parents[1]
QUOTED = re.compile(r"'([a-z0-9-]+)'")

# (file, pattern whose first group holds the engine list, how to read the ids out of it)
COPIES = {
    "web/lib/security-scanner.cjs": (r"\[([^\]]*)\]\.includes\(engine\)", QUOTED),
    "web/lib/mcp-workflows.cjs": (r"z\.enum\(\[([^\]]*'semgrep'[^\]]*)\]\)", QUOTED),
    "web/public/security-platform.js": (r"\[([^\]]*)\]\.filter\(id => \$\(`security-", QUOTED),
    "web/public/index.html": (
        r'<fieldset id="security-scan-options">(.*?)</fieldset>',
        re.compile(r'<input id="security-([a-z0-9]+)" type="checkbox"'),
    ),
}


# The same for the ids of the model code scan's checks, and for the number of them the form states.
CHECK_COPY = (
    "web/lib/security-scanner.cjs",
    r"MODEL_CHECKS = Object\.freeze\(\[([^\]]*)\]\)",
    QUOTED,
)
CHECK_COUNT = (
    "web/public/index.html",
    r"Model code scan \S+ ((?:\d+) checks)",
    re.compile(r"\d+"),
)


def _read(relative, pattern, item):
    text = ROOT.joinpath(*relative.split("/")).read_text(encoding="utf-8")
    blocks = re.findall(pattern, text, re.S)
    assert len(blocks) == 1, f"{relative}: the list was not found exactly once"
    return tuple(item.findall(blocks[0]))


def _ids(relative):
    return _read(relative, *COPIES[relative])


@pytest.mark.parametrize("relative", sorted(COPIES))
def test_given_a_workbench_copy_of_the_engine_ids_when_read_then_it_matches_the_registry(
    relative,
):
    assert _ids(relative) == engines.ENGINE_IDS, f"{relative} disagrees with ENGINE_IDS"


def test_given_the_workbench_copies_of_the_model_checks_when_read_then_they_match_the_registry():
    ids = tuple(check.id for check in CHECKS)
    assert _read(*CHECK_COPY) == ids, f"{CHECK_COPY[0]} disagrees with CHECKS"
    assert _read(*CHECK_COUNT) == (str(len(ids)),), f"{CHECK_COUNT[0]} disagrees with CHECKS"


class _Reached(Exception):
    """Raised by the fake external scan: the engine list got past scan_repository's gate."""


@pytest.mark.parametrize("engine", engines.ENGINE_IDS)
def test_given_a_registered_engine_id_when_scanning_then_the_gate_accepts_it(engine, tmp_path):
    (tmp_path / "app.py").write_bytes(b"x = 1\n")
    seen = []

    def external(_files, requested):
        seen.append(list(requested))
        raise _Reached

    with pytest.raises(_Reached):
        scan_repository(str(tmp_path), engines=[engine], external=external)
    assert seen == [[engine]]
