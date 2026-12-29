"""ISST repository/branch discovery and headless outcome write-back."""

from __future__ import annotations

import json
import urllib.parse

import pytest

from threatlint import isst, servicenow as sn
from threatlint.avit_report import ResolveError


INSTANCE = "https://example.service-now.com"
ISST = "ISST1234567"
AVIT = "AVIT000000000000001"
OTHER_BRANCH = "AVIT000000000000002"
OTHER_PROJECT = "AVIT000000000000003"
SYS_ID = "a" * 32
ISST_ROW = {
    "sys_id": {"value": SYS_ID},
    "number": {"value": ISST},
    "sys_class_name": {"value": "u_isst_task", "display_value": "Information Security Scan Task"},
    "u_scm_tool": {"display_value": "Azure DevOps"},
    "u_organization_name": {"display_value": "contoso"},
    "u_project_name": {"display_value": "Platform"},
    "u_repository": {"display_value": "compliance-backend"},
    "u_repository_url": {
        "display_value": "https://dev.azure.com/contoso/Platform/_git/compliance-backend"
    },
    "u_project_branch": {"display_value": "develop"},
}


def avit(number: str, *, branch: str = "develop", project: str = "Platform") -> dict:
    return {
        "sys_id": {"value": number[-1] * 32},
        "number": {"value": number},
        "u_scm_tool": {"display_value": "ADO"},
        "u_organization_name": {"display_value": "contoso"},
        "u_project_name": {"display_value": project},
        "u_repository": {"display_value": "compliance-backend"},
        "u_project_branch": {"display_value": branch},
    }


class FakeServiceNow:
    def __init__(self, isst_row=None, avits=None, attachments=None):
        self.isst_row = isst_row or ISST_ROW
        self.avits = (
            avits
            if avits is not None
            else [
                avit(AVIT),
                avit(OTHER_BRANCH, branch="main"),
                avit(OTHER_PROJECT, project="Different"),
            ]
        )
        self.attachments = attachments if attachments is not None else []
        self.calls = []

    def __call__(self, url, *, data=None, headers, method=None):
        self.calls.append((method or ("POST" if data is not None else "GET"), url, data))
        parsed = urllib.parse.urlsplit(url)
        query = urllib.parse.parse_qs(parsed.query)
        if parsed.path.endswith("/api/now/table/task"):
            return {"result": [self.isst_row]}
        if parsed.path.endswith("/api/now/table/u_isst_task"):
            return {"result": [self.isst_row]}
        if parsed.path.endswith(f"/api/now/table/{sn.AVIT_TABLE}"):
            assert query["sysparm_query"] in (
                ["u_repository=compliance-backend^ORDERBYsys_id"],
                ["repository=compliance-backend^ORDERBYsys_id"],
            )
            offset, limit = (int(query[f"sysparm_{name}"][0]) for name in ("offset", "limit"))
            listed = self.avits if query["sysparm_query"][0].startswith("u_repository=") else []
            return {"result": listed[offset : offset + limit]}
        if parsed.path.endswith("/api/now/attachment"):
            return {"result": self.attachments}
        if parsed.path.endswith("/api/now/attachment/file"):
            assert data.startswith(b"PK")
            return {"result": {"sys_id": "b" * 32}}
        if parsed.path.endswith(f"/api/now/table/u_isst_task/{SYS_ID}") and method == "PATCH":
            assert "state" not in json.loads(data)
            return {"result": {"number": ISST}}
        raise AssertionError(url)


def test_isst_discovers_only_exact_repo_and_branch_from_its_task_subclass(monkeypatch):
    fake = FakeServiceNow()
    monkeypatch.setattr(sn, "_request_json", fake)
    monkeypatch.setattr(sn, "field_labels", lambda *_: {})
    record, numbers = isst.discover(INSTANCE, "token", ISST.lower())
    assert numbers == [AVIT]
    assert record["table"] == "u_isst_task" and record["sys_id"] == SYS_ID
    assert record["target"]["branch"] == "develop"
    assert record["target"]["web_url"].endswith("/_git/compliance-backend")
    assert all(method == "GET" for method, _url, _data in fake.calls)


def test_isst_unions_both_repository_columns_without_duplicate_avits(monkeypatch):
    fake = FakeServiceNow(avits=[avit(AVIT)])
    original = fake.__call__
    second_number = "AVIT000000100065237"
    second = avit(second_number)
    second["repository"] = second.pop("u_repository")

    def mixed_columns(url, *, data=None, headers, method=None):
        if f"/table/{sn.AVIT_TABLE}?" in url:
            query = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)["sysparm_query"][0]
            fake.calls.append((method or "GET", url, data))
            return {
                "result": [avit(AVIT), second] if query.startswith("repository=") else [avit(AVIT)]
            }
        return original(url, data=data, headers=headers, method=method)

    monkeypatch.setattr(sn, "_request_json", mixed_columns)
    monkeypatch.setattr(sn, "field_labels", lambda *_: {})
    _record, numbers = isst.discover(INSTANCE, "token", ISST)
    assert numbers == [AVIT, second_number]
    queries = [
        urllib.parse.parse_qs(urllib.parse.urlsplit(url).query)["sysparm_query"][0]
        for _method, url, _data in fake.calls
        if f"/table/{sn.AVIT_TABLE}?" in url
    ]
    assert queries == [
        "u_repository=compliance-backend^ORDERBYsys_id",
        "repository=compliance-backend^ORDERBYsys_id",
    ]


def test_isst_can_derive_repository_from_url_and_branch_from_description(monkeypatch):
    row = {
        "sys_id": {"value": SYS_ID},
        "number": {"value": ISST},
        "sys_class_name": {"value": "u_isst_task"},
        "description": {
            "value": "Repository URL: https://dev.azure.com/contoso/Platform/_git/compliance-backend\nBranch Name: refs/heads/develop"
        },
    }
    fake = FakeServiceNow(isst_row=row)
    monkeypatch.setattr(sn, "_request_json", fake)
    monkeypatch.setattr(sn, "field_labels", lambda *_: {})
    record, numbers = isst.discover(INSTANCE, "token", ISST)
    assert numbers == [AVIT] and record["target"]["organization"] == "contoso"


def test_isst_uses_unique_task_class_metadata_when_task_rows_are_hidden(monkeypatch):
    def request(url, **_kwargs):
        path = urllib.parse.urlsplit(url).path
        if path.endswith("/table/task"):
            return {"result": []}
        if path.endswith("/table/sys_db_object"):
            return {"result": [{"name": "u_isst_task", "label": "Information Security Task"}]}
        if path.endswith("/table/u_isst_task"):
            return {"result": [ISST_ROW]}
        raise AssertionError(url)

    monkeypatch.setattr(sn, "_request_json", request)
    record = isst._record(INSTANCE, "token", ISST)
    assert record["table"] == "u_isst_task" and record["sys_id"] == SYS_ID


def test_isst_can_follow_scan_assessment_for_repo_and_branch(monkeypatch):
    assessment_id = "b" * 32
    row = {
        "sys_id": {"value": SYS_ID},
        "number": {"value": ISST},
        "sys_class_name": {"value": "u_isst_task"},
        "scan_asmt_details": {
            "value": assessment_id,
            "link": f"{INSTANCE}/api/now/table/x_inpe_information_scan_assessments/{assessment_id}",
        },
    }
    assessment = {
        "sys_id": {"value": assessment_id},
        "repo_url": {
            "display_value": "https://dev.azure.com/contoso/Platform/_git/compliance-backend"
        },
        "repo_name": {"display_value": "compliance-backend"},
        "project_ado": {"display_value": "Platform"},
        "branch_name": {"display_value": "develop"},
    }
    fake = FakeServiceNow(isst_row=row)
    original = fake.__call__

    def request(url, **kwargs):
        if f"/x_inpe_information_scan_assessments/{assessment_id}" in url:
            return {"result": assessment}
        return original(url, **kwargs)

    monkeypatch.setattr(sn, "_request_json", request)
    monkeypatch.setattr(sn, "field_labels", lambda *_: {})
    record, numbers = isst.discover(INSTANCE, "token", ISST)
    assert numbers == [AVIT]
    assert record["target"]["organization"] == "contoso"
    assert record["target"]["project"] == "Platform"
    assert record["target"]["branch"] == "develop"


def test_isst_rejects_conflicting_repository_and_missing_branch(monkeypatch):
    row = {**ISST_ROW, "u_repository": {"display_value": "wrong-repository"}}
    fake = FakeServiceNow(isst_row=row)
    monkeypatch.setattr(sn, "_request_json", fake)
    with pytest.raises(ResolveError, match="conflicts with its repository URL"):
        isst.discover(INSTANCE, "token", ISST)
    assert not any(f"/table/{sn.AVIT_TABLE}" in url for _method, url, _data in fake.calls)

    fake = FakeServiceNow(
        isst_row={key: value for key, value in ISST_ROW.items() if key != "u_project_branch"}
    )
    monkeypatch.setattr(sn, "_request_json", fake)
    with pytest.raises(ResolveError, match="exact branch name"):
        isst.discover(INSTANCE, "token", ISST)


def test_isst_rejects_ambiguous_avit_on_same_repo_branch(monkeypatch):
    incomplete = avit(AVIT)
    incomplete.pop("u_organization_name")
    fake = FakeServiceNow(avits=[incomplete])
    monkeypatch.setattr(sn, "_request_json", fake)
    monkeypatch.setattr(sn, "field_labels", lambda *_: {})
    with pytest.raises(ResolveError, match="incomplete repository identity"):
        isst.discover(INSTANCE, "token", ISST)


def test_true_positive_report_is_attached_and_linked_without_closing_isst(monkeypatch):
    fake = FakeServiceNow()
    monkeypatch.setattr(sn, "_request_json", fake)
    record = {"number": ISST, "table": "u_isst_task", "sys_id": SYS_ID, "avits": [AVIT]}
    name = f"{AVIT}-threatlint-fp-review-20261104T190000123456Z.docx"
    result = isst.summarize(
        INSTANCE,
        "token",
        record,
        [
            {
                "avit": AVIT,
                "disposition": "TRUE POSITIVE",
                "completed": True,
                "attachment_name": name,
                "report_bytes": b"PKword",
            }
        ],
    )
    assert not result["closure_ready"]
    assert result["attachment_links"][AVIT] == f"{INSTANCE}/sys_attachment.do?sys_id={'b' * 32}"
    assert any("/attachment/file?" in url for _method, url, _data in fake.calls)
    patches = [json.loads(data) for method, _url, data in fake.calls if method == "PATCH"]
    assert len(patches) == 1 and "True positives detected by Threatlint" in patches[0]["comments"]
    assert result["attachment_links"][AVIT] in patches[0]["comments"]
    assert "state" not in patches[0]


def test_all_completed_false_positives_suggest_isst_and_scan_closure(monkeypatch):
    fake = FakeServiceNow()
    monkeypatch.setattr(sn, "_request_json", fake)
    record = {"number": ISST, "table": "u_isst_task", "sys_id": SYS_ID, "avits": [AVIT]}
    result = isst.summarize(
        INSTANCE,
        "token",
        record,
        [{"avit": AVIT, "disposition": "FALSE POSITIVE", "completed": True}],
    )
    assert result["closure_ready"]
    assert "This ISST and SCAN request can be closed" in result["comment"]
    assert not any("/attachment/file?" in url for _method, url, _data in fake.calls)


def test_incomplete_false_positive_never_suggests_closure(monkeypatch):
    fake = FakeServiceNow()
    monkeypatch.setattr(sn, "_request_json", fake)
    record = {"number": ISST, "table": "u_isst_task", "sys_id": SYS_ID, "avits": [AVIT]}
    result = isst.summarize(
        INSTANCE,
        "token",
        record,
        [{"avit": AVIT, "disposition": "FALSE POSITIVE", "completed": False}],
    )
    assert (
        not result["closure_ready"] and "Keep this ISST and SCAN request open" in result["comment"]
    )
    assert "can be closed" not in result["comment"]


def test_invalid_true_positive_report_stops_before_writes(monkeypatch):
    fake = FakeServiceNow()
    monkeypatch.setattr(sn, "_request_json", fake)
    record = {"number": ISST, "table": "u_isst_task", "sys_id": SYS_ID, "avits": [AVIT]}
    with pytest.raises(ResolveError, match="valid PDF report"):
        isst.summarize(
            INSTANCE,
            "token",
            record,
            [
                {
                    "avit": AVIT,
                    "disposition": "TRUE POSITIVE",
                    "completed": True,
                    "attachment_name": f"{AVIT}-threatlint-fp-review.docx",
                    "report_bytes": b"not Word",
                }
            ],
        )
    assert not any(method in ("POST", "PATCH") for method, _url, _data in fake.calls)


def test_earlier_reports_for_the_avit_are_replaced_on_the_isst(monkeypatch):
    """ServiceNow cannot overwrite an attachment: earlier reports for this AVIT are deleted, then the new one is attached."""
    name = f"{AVIT}-threatlint-fp-review-20261126T141040748000Z.docx"
    row = lambda file_name, sys_id: {
        "sys_id": sys_id,
        "file_name": file_name,
        "table_name": "u_isst_task",
        "table_sys_id": SYS_ID,
    }
    unrelated = row("scan-request.xlsx", "e" * 32)
    other_avit = row("AVIT000000000000999-threatlint-fp-review.docx", "f" * 32)
    fake = FakeServiceNow(
        attachments=[
            row(f"{AVIT}-threatlint-fp-review.docx", "c" * 32),
            row(
                f"[ONE PAGER SUMMARY] {AVIT}-threatlint-fp-review-20261120T100000000000Z.pdf",
                "d" * 32,
            ),
            unrelated,
            other_avit,
        ]
    )
    original = fake.__call__

    def request(url, *, data=None, headers, method=None):
        if method == "DELETE":
            fake.calls.append((method, url, data))
            removed = url.rsplit("/", 1)[1]
            fake.attachments = [item for item in fake.attachments if item["sys_id"] != removed]
            return {}
        return original(url, data=data, headers=headers, method=method)

    monkeypatch.setattr(sn, "_request_json", request)
    record = {"number": ISST, "table": "u_isst_task", "sys_id": SYS_ID, "avits": [AVIT]}
    result = isst.summarize(
        INSTANCE,
        "token",
        record,
        [
            {
                "avit": AVIT,
                "disposition": "TRUE POSITIVE",
                "completed": True,
                "attachment_name": name,
                "report_bytes": b"PKword",
            }
        ],
    )
    deleted = [url.rsplit("/", 1)[1] for method, url, _data in fake.calls if method == "DELETE"]
    assert deleted == ["c" * 32, "d" * 32]
    assert fake.attachments == [unrelated, other_avit]
    uploads = [url for _method, url, _data in fake.calls if "/attachment/file?" in url]
    assert len(uploads) == 1 and urllib.parse.quote_plus(name) in uploads[0]
    assert result["attachment_links"][AVIT].endswith("b" * 32)
    first_upload = next(
        index for index, call in enumerate(fake.calls) if "/attachment/file?" in call[1]
    )
    assert all(index < first_upload for index, call in enumerate(fake.calls) if call[0] == "DELETE")


def test_isst_comment_requires_matching_stored_record(monkeypatch):
    fake = FakeServiceNow()
    original = fake.__call__

    def wrong_record(url, *, data=None, headers, method=None):
        if method == "PATCH":
            fake.calls.append((method, url, data))
            return {"result": {"number": "ISST9999999", "sys_id": "b" * 32}}
        return original(url, data=data, headers=headers, method=method)

    monkeypatch.setattr(sn, "_request_json", wrong_record)
    record = {"number": ISST, "table": "u_isst_task", "sys_id": SYS_ID, "avits": [AVIT]}
    with pytest.raises(ResolveError, match="did not confirm the comment"):
        isst.summarize(
            INSTANCE,
            "token",
            record,
            [{"avit": AVIT, "disposition": "FALSE POSITIVE", "completed": True}],
        )
    assert any(method == "PATCH" for method, _url, _data in fake.calls)


def test_summarize_number_reads_avit_outcomes_and_names_only_the_tp_reports(monkeypatch):
    """`isst summarize` (CLI path): discover AVITs, read each one's disposition, and summarize with the attachment
    of each true positive's report."""
    from threatlint import sctask

    record = {
        "number": ISST,
        "table": "u_isst_task",
        "sys_id": SYS_ID,
        "avits": [AVIT, OTHER_BRANCH],
    }
    monkeypatch.setattr(
        isst, "discover", lambda instance, token, number: (record, [AVIT, OTHER_BRANCH])
    )
    name = f"{AVIT}-threatlint-fp-review.docx"
    outcomes = {
        AVIT: {"avit": AVIT, "disposition": "TRUE POSITIVE", "report": "att1", "report_name": name},
        OTHER_BRANCH: {
            "avit": OTHER_BRANCH,
            "disposition": "FALSE POSITIVE",
            "report": None,
            "report_name": None,
        },
    }
    monkeypatch.setattr(sctask, "avit_outcome", lambda instance, token, avit: outcomes[avit])
    captured = {}

    def fake_summarize(instance, token, rec, items):
        captured["items"] = items
        return {
            "isst": ISST,
            "attachment_links": {AVIT: "u"},
            "closure_ready": False,
            "comment": "ok",
        }

    monkeypatch.setattr(isst, "summarize", fake_summarize)
    result = isst.summarize_number(INSTANCE, "token", ISST, yes=True)
    assert result["isst"] == ISST
    tp = next(item for item in captured["items"] if item["avit"] == AVIT)
    assert tp["report"] == "att1" and tp["attachment_name"] == name and tp["completed"]
    fp = next(item for item in captured["items"] if item["avit"] == OTHER_BRANCH)
    assert "report" not in fp and fp["completed"]


@pytest.mark.parametrize("second", [b"PKword", b"not Word"], ids=["valid", "invalid"])
def test_each_report_on_an_avit_is_read_when_it_is_attached(monkeypatch, second):
    """The reports of a long ISST are never held together; one that is not a report stops the summary there."""
    from threatlint import avit_resolve, sctask

    steps = []
    contents = {"att1": b"PKword", "att2": second}

    def download(instance, token, attachment_id):
        steps.append(f"read {attachment_id}")
        return contents[attachment_id]

    def attach(instance, token, sys_id, number, files, **_options):
        steps.append(f"attach {number}")
        return {name: "b" * 32 for name, _content, _type in files}

    monkeypatch.setattr(sctask, "_download", download)
    monkeypatch.setattr(avit_resolve, "replace_reports", attach)
    monkeypatch.setattr(sn, "_request_json", FakeServiceNow())
    record = {
        "number": ISST,
        "table": "u_isst_task",
        "sys_id": SYS_ID,
        "avits": [AVIT, OTHER_BRANCH],
    }
    outcomes = [
        {
            "avit": number,
            "disposition": "TRUE POSITIVE",
            "completed": True,
            "report": f"att{index}",
            "attachment_name": f"{number}-threatlint-fp-review.docx",
        }
        for index, number in enumerate(record["avits"], 1)
    ]
    first = ["read att1", f"attach {AVIT}", "read att2"]
    if second == b"PKword":
        assert len(isst.summarize(INSTANCE, "token", record, outcomes)["attachment_links"]) == 2
        assert steps == [*first, f"attach {OTHER_BRANCH}"]
    else:
        with pytest.raises(ResolveError) as error:
            isst.summarize(INSTANCE, "token", record, outcomes)
        assert steps == first
        assert str(error.value) == (
            f"{OTHER_BRANCH} has no valid PDF report to attach to {ISST}. {ISST} is partly updated: reports of 1 "
            "AVIT are attached, and the comment was not added. Run the summary again."
        )


def test_an_isst_that_waited_for_its_turn_reports_what_is_true_then(monkeypatch):
    """Of what was read before the wait, only an AVIT that changed or is new on the branch is read again."""
    from threatlint import sctask

    listed, versions, reads, summarized = (
        [AVIT, OTHER_BRANCH],
        {AVIT: "1", OTHER_BRANCH: "1"},
        [],
        [],
    )
    record = {"number": ISST, "table": "u_isst_task", "sys_id": SYS_ID}
    monkeypatch.setattr(isst, "discover", lambda *_: ({**record, "avits": [*listed]}, [*listed]))

    def outcome(_instance, _token, number):
        reads.append(number)
        version = f"{versions[number]} 2026-12-29 10:00:00"
        return {"avit": number, "disposition": "FALSE POSITIVE", "version": version}

    def request(url, **_options):
        assert "numberIN" in urllib.parse.unquote(url)
        rows = [
            {"number": number, "sys_mod_count": count, "sys_updated_on": "2026-12-29 10:00:00"}
            for number, count in versions.items()
        ]
        return {"result": rows}

    def turn():
        assert reads == [AVIT, OTHER_BRANCH] and not summarized
        versions.update({OTHER_BRANCH: "2", OTHER_PROJECT: "1"})
        listed.append(OTHER_PROJECT)

    def summarize(_instance, _token, current, outcomes):
        summarized.append((current["avits"], [item["avit"] for item in outcomes]))
        return {"attachment_links": {}, "closure_ready": True}

    monkeypatch.setattr(sctask, "avit_outcome", outcome)
    monkeypatch.setattr(sn, "_request_json", request)
    monkeypatch.setattr(isst, "summarize", summarize)
    isst.summarize_number(INSTANCE, "token", ISST, yes=True, turn=turn)
    assert reads[2:] == [OTHER_BRANCH, OTHER_PROJECT]
    assert summarized == [(listed, listed)]


def test_summarize_number_errors_when_a_true_positive_has_no_report(monkeypatch):
    from threatlint import sctask

    record = {"number": ISST, "table": "u_isst_task", "sys_id": SYS_ID, "avits": [AVIT]}
    monkeypatch.setattr(isst, "discover", lambda *a, **k: (record, [AVIT]))
    monkeypatch.setattr(
        sctask,
        "avit_outcome",
        lambda *a, **k: {
            "avit": AVIT,
            "disposition": "TRUE POSITIVE",
            "report": None,
            "report_name": None,
        },
    )
    with pytest.raises(ResolveError, match="no readable Threatlint report"):
        isst.summarize_number(INSTANCE, "token", ISST, yes=True)


def test_isst_discovery_has_no_avit_limit(monkeypatch):
    """An ISST may name any number of AVITs, more than the 4,000 discovery once stopped at."""
    many = [f"AVIT{9000000 + index:07d}" for index in range(4321)]
    fake = FakeServiceNow(avits=[avit(number) for number in many])
    monkeypatch.setattr(sn, "_request_json", fake)
    monkeypatch.setattr(sn, "field_labels", lambda *_: {})
    _record, numbers = isst.discover(INSTANCE, "token", ISST)
    assert numbers == many


@pytest.mark.parametrize(
    ("second_page", "message"),
    [("error", "stopped answering after 200 AVITs"), ("same", "returned the same AVITs again")],
)
def test_isst_discovery_never_returns_a_part_of_the_avits(monkeypatch, second_page, message):
    """A later page that fails, or an instance that ignores the offset, is an error: no AVIT is lost unseen."""
    fake = FakeServiceNow(avits=[avit(f"AVIT{9000000 + index:07d}") for index in range(300)])

    def request(url, **kwargs):
        if "sysparm_offset=200" in url:
            if second_page == "error":
                raise sn.ServiceNowError("timed out")
            url = url.replace("sysparm_offset=200", "sysparm_offset=0")
        return fake(url, **kwargs)

    monkeypatch.setattr(sn, "_request_json", request)
    monkeypatch.setattr(sn, "field_labels", lambda *_: {})
    with pytest.raises(ResolveError, match=message):
        isst.discover(INSTANCE, "token", ISST)


def test_isst_comment_names_every_avit_of_a_long_list(monkeypatch):
    fake = FakeServiceNow()
    monkeypatch.setattr(sn, "_request_json", fake)
    many = [f"AVIT{9000000 + index:07d}" for index in range(2000)]
    outcomes = [
        {"avit": number, "disposition": "FALSE POSITIVE", "completed": True} for number in many
    ]
    record = {"number": ISST, "sys_id": SYS_ID, "table": "u_isst_task", "avits": many}
    assert isst.summarize(INSTANCE, "token", record, outcomes)["closure_ready"] is True
    comments = [
        json.loads(data)["comments"] for method, _url, data in fake.calls if method == "PATCH"
    ]
    assert max(map(len, comments)) <= 3500
    assert sn._AVIT_PATTERN.findall(" ".join(comments)) == many
