"""ServiceNow catalog tasks (SCTASK) that ask AppSec to review one or more AVITs.

  threatlint sctask avits <SCTASK>          list the AVIT numbers named in the task's description
  threatlint sctask close <SCTASK> [--yes]  after the AVITs are reviewed: attach each AVIT's Threatlint report
                                            to the task, comment on every AVIT's outcome, and close the task

The task is closed (Closed Complete) only when every AVIT it names has a TRUE POSITIVE or FALSE POSITIVE
verdict. Otherwise the comment is added and the task stays open, listing what still needs a decision.
Each AVIT's outcome and report are read back from the AVIT itself (its Threatlint work note and attached
PDF report), so nothing is kept locally between the review and the close.
"""

from __future__ import annotations

import contextlib
import json
import os
import sys
import urllib.parse

from threatlint import servicenow as sn
from threatlint import sctask_cli, sctask_text, servicenow_records
from threatlint.finding_review import CONSERVATIVE_BASIS, is_conservative, normalize_verdict
from threatlint.avit_resolve import (
    AMBIGUOUS_COMMENT,
    CLOSING_COMMENT,
    TRUE_POSITIVE_COMMENT,
    UNVERIFIED_COMMENT,
    ResolveError,
    _confirm,
    _false_positive_choices,
    _session,
)
from threatlint.sctask_text import (
    _SCTASK,
    closing_comment,
    comment_chunks,
    parse_sctask_numbers,
)
from threatlint.servicenow_report_names import FP_REVIEW_STEM, fp_review_pattern
from threatlint.servicenow_table import attachment_url, attachments_query, is_sys_id, record_url
from threatlint.sctask_cli import add_sctask_parser

TABLE = "sc_task"
# Closed Complete; override for instances with a different choice list.
CLOSED_STATE = os.environ.get("THREATLINT_SNOW_SCTASK_CLOSED_STATE", "3")
# What ServiceNow counts and dates on every change of a record.
_VERSION_FIELDS = ("sys_mod_count", "sys_updated_on")
REPORT_SUFFIX = f"{FP_REVIEW_STEM}.pdf"
ACCESS_HELP = (
    "The OAuth client needs read and write access to the sc_task table (and to sys_attachment for it). "
    "Ask the ServiceNow team to add sc_task to the client's ACLs."
)


def avits_in(text: str) -> list[str]:
    """AVIT numbers in free text, in order of appearance, without duplicates."""
    return sctask_text.avits_in(text, sn._AVIT_PATTERN)


def _auth(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def fetch(instance: str, token: str, number: str) -> dict:
    query = urllib.parse.urlencode(
        {
            "sysparm_query": f"number={number}",
            "sysparm_display_value": "all",
            "sysparm_limit": "1",
            "sysparm_fields": "sys_id,number,state,short_description,description,active",
        }
    )
    rows = sn._request_json(f"{instance}/api/now/table/{TABLE}?{query}", headers=_auth(token)).get(
        "result", []
    )
    if not rows:
        raise ResolveError(f"{number} was not found or is not readable. {ACCESS_HELP}")
    row = sn._flatten(rows[0])
    if not is_sys_id(row.get("sys_id", "")):
        raise ResolveError(f"{number} returned an unexpected sys_id")
    # These name the AVITs, so they are read whole: a cut would lose the AVITs after it.
    for name in ("short_description", "description"):
        if name in row:
            row[name] = servicenow_records.field_value(rows[0][name], None)
    return row


def _version(row: dict) -> str:
    """Which version of its record a row is, or '' when ServiceNow does not say."""
    parts = [sn._field_value(row.get(name)) for name in _VERSION_FIELDS]
    return " ".join(parts) if all(parts) else ""


def avit_outcome(instance: str, token: str, avit: str) -> dict:
    """What Threatlint recorded on the AVIT: disposition (from its work note), state, and its report attachment."""
    query = urllib.parse.urlencode(
        {
            "sysparm_query": f"number={avit}",
            "sysparm_display_value": "all",
            "sysparm_limit": "1",
            "sysparm_fields": ",".join(("sys_id,number,state,work_notes", *_VERSION_FIELDS)),
        }
    )
    rows = sn._request_json(
        f"{instance}/api/now/table/{sn.AVIT_TABLE}?{query}", headers=_auth(token)
    ).get("result", [])
    if not rows:
        return {"avit": avit, "disposition": "NOT FOUND", "state": "", "report": None}
    row = sn._flatten(rows[0])
    if not is_sys_id(row.get("sys_id", "")):
        raise ResolveError(f"{avit} returned an unexpected sys_id")
    notes = row.get("work_notes", "")
    disposition = sctask_text.journal_disposition(
        notes,
        (
            (CLOSING_COMMENT, "FALSE POSITIVE"),
            (TRUE_POSITIVE_COMMENT, "TRUE POSITIVE"),
            (AMBIGUOUS_COMMENT.split(".")[0], "AMBIGUOUS"),
        ),
    )
    # Read the newest matching report, including the original fixed name and legacy duplicates.
    query = urllib.parse.urlencode(
        {
            "sysparm_query": attachments_query(
                sn.AVIT_TABLE, row["sys_id"], "ORDERBYDESCsys_created_on"
            ),
            "sysparm_fields": "sys_id,file_name,sys_created_on",
            "sysparm_limit": "200",
        }
    )
    attachments = sn._request_json(
        f"{instance}/api/now/attachment?{query}", headers=_auth(token)
    ).get("result")
    if not isinstance(attachments, list):
        raise ResolveError(
            f"ServiceNow did not return a readable report attachment list for {avit}"
        )
    valid_name = fp_review_pattern(avit)
    reports = [
        (match["stamp"] or "", item)
        for item in attachments
        if isinstance(item, dict)
        if (match := valid_name.fullmatch(str(item.get("file_name", ""))))
        and is_sys_id(item.get("sys_id", ""))
    ]
    latest = max(reports, key=lambda pair: pair[0])[1] if reports else None
    # The one-page summary attached with that report, when the AVIT has one (reviews before it existed do not).
    from threatlint.one_pager import attachment_name as summary_name  # noqa: PLC0415

    summary = next(
        (
            item
            for item in attachments
            if isinstance(item, dict)
            and latest
            and str(item.get("file_name", "")) == summary_name(latest["file_name"])
            and is_sys_id(item.get("sys_id", ""))
        ),
        None,
    )
    result = normalize_verdict(
        {
            "avit": avit,
            "disposition": disposition,
            "state": row.get("state", ""),
            "report": latest["sys_id"] if latest else None,
            "report_name": latest["file_name"] if latest else None,
            # Read before the attachments, so a change between the two reads makes this outcome an old one.
            **({"version": version} if (version := _version(rows[0])) else {}),
            **(
                {"summary": summary["sys_id"], "summary_name": summary["file_name"]}
                if summary
                else {}
            ),
        }
    )
    if not result["disposition"]:  # Workflow states are not finding decisions.
        result["disposition"] = disposition
    if disposition == "TRUE POSITIVE":
        latest_note = notes[notes.index(TRUE_POSITIVE_COMMENT) :].splitlines()[0]
        if (
            CONSERVATIVE_BASIS in latest_note
            or "False positive was not proven beyond reasonable doubt" in latest_note
        ):
            result.update(unverified=True, decision_basis=CONSERVATIVE_BASIS)
        elif UNVERIFIED_COMMENT in latest_note:
            result["unverified"] = True
    return result


def read_outcomes(instance: str, token: str, avits: list[str], earlier=()) -> list[dict]:
    """The outcome of every AVIT. One of `earlier` still counts when its AVIT is the version it was read from.

    Asking for the versions takes one request for every AVIT_QUERY_CHUNK AVITs, reading an outcome two for each.
    """
    known = {item["avit"]: item for item in earlier if item.get("version")}
    current: dict[str, str] = {}
    for chunk in sn._chunks([avit for avit in avits if avit in known]):
        query = urllib.parse.urlencode(
            {
                "sysparm_query": f"numberIN{','.join(chunk)}",
                "sysparm_display_value": "all",
                "sysparm_limit": str(len(chunk)),
                "sysparm_fields": ",".join(("number", *_VERSION_FIELDS)),
            }
        )
        rows = sn._request_json(
            f"{instance}/api/now/table/{sn.AVIT_TABLE}?{query}", headers=_auth(token)
        ).get("result", [])
        current |= {sn._field_value(row.get("number")): _version(row) for row in rows}
    return [
        known[avit]
        if avit in known and current.get(avit) == known[avit]["version"]
        else avit_outcome(instance, token, avit)
        for avit in avits
    ]


def _download(instance: str, token: str, attachment_id: str) -> bytes:
    return sn.request_body(
        attachment_url(instance, attachment_id, file=True),
        headers={**_auth(token), "Accept": "*/*"},
    )


@contextlib.contextmanager
def attaching(number: str, attached, again: str):
    """Reads and attaches one AVIT's report; a failure after the first one also says how the record was left."""
    try:
        yield
    except (ResolveError, sn.ServiceNowError) as exc:
        if not attached:
            raise
        reason = str(exc)
        raise ResolveError(
            f"{reason}{'' if reason.endswith(('.', '!', '?')) else '.'} {number} is partly updated: reports of "
            f"{len(attached)} AVIT{'' if len(attached) == 1 else 's'} are attached, and the comment was not added. "
            f"Run {again} again."
        ) from exc


def _read_task(instance: str, token: str, number: str, earlier=()) -> tuple[dict, list[dict]]:
    """The task and the outcome of every AVIT it names; refused when they do not allow an update."""
    task = fetch(instance, token, number)
    avits = avits_in(task.get("description", "") + "\n" + task.get("short_description", ""))
    if not avits:
        raise ResolveError(f"{number} names no AVIT numbers in its description")
    outcomes = read_outcomes(instance, token, avits, earlier)
    closed_positives = [
        item["avit"]
        for item in outcomes
        if item["disposition"] == "TRUE POSITIVE"
        and (
            str(item.get("state", "")).strip().lower().startswith("closed")
            or str(item.get("state", "")).strip() == _false_positive_choices()[0]
        )
    ]
    if closed_positives:
        raise ResolveError(
            f"Cannot update {number}: true-positive AVITs {', '.join(closed_positives)} "
            "remain closed in ServiceNow; verify or reopen them before updating the task"
        )
    missing_decided = [
        item["avit"]
        for item in outcomes
        if item["disposition"] in ("TRUE POSITIVE", "FALSE POSITIVE") and not item["report"]
    ]
    if missing_decided:
        raise ResolveError(
            f"Cannot update {number}: no readable Threatlint report is attached to "
            f"{', '.join(missing_decided)}; attach the AVIT report before closing the task"
        )
    return task, outcomes


def close(
    instance: str,
    token: str,
    number: str,
    yes: bool,
    out=None,
    leave_open: bool = False,
    turn=None,
) -> dict:
    """Attach every report, comment, and close the task when all is decided.

    `turn` (avit_cli.write_turn) waits between the reads and the first write. What was read is then checked: the task
    is read again, and so is every AVIT that changed or that the task names since.
    """
    out = sys.stdout if out is None else out
    task, outcomes = _read_task(instance, token, number)
    closing = sctask_text.all_decided(outcomes) and not leave_open
    for item in outcomes:
        print(
            f"  {item['avit']} : {item['disposition']}{' · report attached' if item['report'] else ' · no Threatlint report'}",
            file=out,
        )
    _confirm(
        f"{number}: attach {sum(bool(item['report']) for item in outcomes)} report(s), add the comment"
        f"{' and close the task' if closing else ' (the task stays open)'}?",
        yes,
    )
    if turn:
        turn()
        task, outcomes = _read_task(instance, token, number, outcomes)
    decided = sctask_text.all_decided(outcomes)
    closing = decided and not leave_open
    from threatlint import report_document  # noqa: PLC0415
    from threatlint.avit_resolve import replace_reports  # noqa: PLC0415

    attached: list[str] = []
    for item in outcomes:
        if not item["report"]:
            continue
        # Read the AVIT's current report first; ServiceNow cannot overwrite an attachment, so earlier
        # Threatlint reports for this AVIT on the task are deleted before the current one is attached.
        report_name = item.get("report_name") or f"{item['avit']}{REPORT_SUFFIX}"
        with attaching(number, attached, "the SCTASK update"):
            files = [
                (
                    report_name,
                    _download(instance, token, item["report"]),
                    report_document.content_type(report_name),
                )
            ]
            if item.get("summary") and item.get("summary_name"):
                files.append(
                    (
                        item["summary_name"],
                        _download(instance, token, item["summary"]),
                        "application/pdf",
                    )
                )
            replace_reports(
                instance,
                token,
                task["sys_id"],
                item["avit"],
                files,
                table=TABLE,
                label=number,
                out=out,
                partial=f"the {number} comment was not added. Run the SCTASK update again to replace both.",
            )
        attached.append(item["avit"])
    # One comment, or several for a task with many AVITs; the task closes with the last.
    comments = comment_chunks(closing_comment(outcomes, leave_open).split("\n"))
    for comment in comments:
        values = {"comments": comment, "work_notes": comment}
        if closing and comment is comments[-1]:
            values.update({"state": CLOSED_STATE, "close_notes": comments[0]})
        stored = (
            sn._request_json(
                record_url(instance, TABLE, task["sys_id"], {"sysparm_fields": "number,state"}),
                method="PATCH",
                data=json.dumps(values).encode(),
                headers={**_auth(token), "Content-Type": "application/json"},
            ).get("result", {})
            or {}
        )
    if closing:
        closed = str(stored.get("state")) == CLOSED_STATE
        print(
            f"  {'✓ Closed ' + number if closed else '! ServiceNow kept ' + number + ' in state ' + str(stored.get('state'))}",
            file=out,
        )
    else:
        print(
            f"  ✓ Comment added; {number} left open{' (it can be closed)' if decided else ' until the remaining AVITs are decided'}",
            file=out,
        )
    return {"sctask": number, "closed": closing, "avits": outcomes}


# ── CLI ───────────────────────────────────────────────────────────────────────


def cmd_sctask(args) -> int:
    return sctask_cli.cmd_sctask(
        args,
        session=_session,
        parse_numbers=parse_sctask_numbers,
        fetch=fetch,
        avits_in=avits_in,
        close=close,
    )
