"""Pure catalog-task number parsing, journal interpretation, and developer comments."""

from __future__ import annotations

import re

from threatlint.avit_report import ResolveError
from threatlint.finding_review import CONSERVATIVE_BASIS, is_conservative, normalize_verdict

_SCTASK = re.compile(r"SCTASK\d{7,10}")


def parse_sctask_numbers(text: str) -> list[str]:
    return list(dict.fromkeys(_SCTASK.findall(str(text or "").upper())))


def avits_in(text: str, pattern: re.Pattern) -> list[str]:
    """AVIT numbers in free text, in order of appearance, without duplicates."""
    return list(dict.fromkeys(pattern.findall(str(text or "").upper())))


def journal_disposition(notes: str, comments: tuple[tuple[str, str], ...]) -> str:
    """The journal is newest-first, so its first matching work note wins."""
    found = sorted((notes.find(text), label) for text, label in comments if text in notes)
    return found[0][1] if found else "NOT REVIEWED"


def all_decided(outcomes: list[dict]) -> bool:
    return all(
        item["disposition"] in ("TRUE POSITIVE", "FALSE POSITIVE") and not is_conservative(item)
        for item in outcomes
    )


def closing_comment(outcomes: list[dict], leave_open: bool = False) -> str:
    """The comment developers see on the task: one line per AVIT, then where to go next."""
    outcomes = [
        normalize_verdict(item) if item["disposition"] == "AMBIGUOUS" else item for item in outcomes
    ]
    decided = all_decided(outcomes)
    opening = (
        "Reviewed by Threatlint. Every AVIT below has a decision, so this task can be closed."
        if leave_open and decided
        else "Reviewed by Threatlint."
        if leave_open
        else "Closed by Threatlint."
    )
    report_status = (
        "Each AVIT below was reviewed against its repository and branch, and its report is attached to this task."
        if all(item.get("report") for item in outcomes)
        else "Available AVIT reports are attached to this task; items without a readable report remain pending."
    )
    lines = [f"{opening} {report_status}", ""]
    for item in outcomes:
        detail = {
            "FALSE POSITIVE": f"- {item['avit']}: false positive, closed by Threatlint.",
            "TRUE POSITIVE": f"- {item['avit']}: true positive, still open. Please remediate it in {item['avit']}.",
        }.get(
            item["disposition"],
            f"- {item['avit']}: not reviewed ({item['disposition'].lower()}); left open for AppSec follow-up.",
        )
        if is_conservative(item):
            decision = (
                "conservative true positive; false positive was not proven beyond reasonable doubt"
                if item.get("decision_basis") == CONSERVATIVE_BASIS
                else "unverified true positive"
            )
            detail = (
                f"- {item['avit']}: {decision}. "
                f"Left open for AppSec follow-up ({'see its report' if item.get('report') else 'report unavailable'}); exploitation remains unverified."
            )
        lines.append(detail)
    true_positives = [item["avit"] for item in outcomes if item["disposition"] == "TRUE POSITIVE"]
    lines.append("")
    if true_positives:
        lines.append(
            f"Developers: {', '.join(true_positives)} {'requires action' if len(true_positives) == 1 else 'require action'} "
            "in the AVIT itself; resolve stated evidence gaps before claiming verification. Each attached report gives the evidence, the proposed fix and the acceptance criteria."
        )
    lines.append(
        "If you have questions about any decision, review the attached report for that AVIT first, then contact Application Security."
    )
    return "\n".join(lines)


def _wrapped(line: str, limit: int):
    """A line longer than one comment, such as a list of AVITs, in parts that end after a comma."""
    while len(line) > limit:
        cut = line.rfind(", ", 0, limit)
        if cut < 0:
            raise ResolveError("A line of the ServiceNow comment is too long for one comment")
        yield line[: cut + 1]
        line = line[cut + 2 :]
    yield line


def comment_chunks(lines: list[str], limit: int = 3500) -> list[str]:
    """The lines as comments of at most `limit` characters each, in order, with nothing left out."""
    chunks: list[str] = []
    current: list[str] = []
    length = 0
    for line in (part for whole in lines for part in _wrapped(whole, limit)):
        if current and length + len(line) + 1 > limit:
            chunks.append("\n".join(current))
            current, length = [], 0
        current.append(line)
        length += len(line) + 1
    if current:
        chunks.append("\n".join(current))
    return chunks
