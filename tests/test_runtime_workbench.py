"""Exercise lifecycle and credential handling without building or scanning real apps."""

import io
import json
from pathlib import Path

import pytest

from threatlint import runtime_workbench as bridge


class Environment:
    def __init__(self, fail=""):
        self.fail = fail
        self.cleaned = False
        self.work = None

    def available(self):
        pass

    def provision(self, state, plan):
        self.work = state["work"]
        assert not (Path(self.work) / "repo" / ".env").exists()
        if self.fail == "build":
            raise RuntimeError("synthetic build failure")

    def deploy(self, state):
        if self.fail == "start":
            raise RuntimeError("synthetic startup failure")

    def run_tests(self, state):
        state["tests"] = {"status": "PASSED"}
        return state

    def probe(self, state, requests):
        return [
            {"id": request["id"], "status": 200, "headers": [], "body": "synthetic-secret"}
            for request in requests
        ]

    def teardown(self, state):
        self.cleaned = True
        state["teardown"] = {"remaining": ["containers"] if self.fail == "cleanup" else []}


def config(tmp_path):
    repo = tmp_path / "source"
    repo.mkdir()
    (repo / "package.json").write_text('{"scripts":{"start":"node app.js"}}')
    (repo / ".env").write_text("PASSWORD=must-not-build")
    return {
        "repoPath": str(repo),
        "paths": ["/"],
        "auth": {"type": "bearer", "token": "synthetic-secret"},
        "limits": {"maxRequests": 20, "timeoutMs": 1000},
    }


def test_ephemeral_scan_cleans_up_and_redacts_echoed_credentials(tmp_path, monkeypatch):
    env = Environment()
    # The folder the Workbench makes, watches and removes.
    monkeypatch.setenv("THREATLINT_REPO_STORE", str(tmp_path))
    result = bridge.run(config(tmp_path), provider=env)
    assert env.cleaned
    assert Path(env.work).parent == tmp_path.resolve()
    assert not Path(env.work).exists()
    assert result["responses"][0]["body"] == "<redacted credential>"
    assert result["cleanup"] == "complete"
    assert result["tests"]["status"] == "PASSED"


@pytest.mark.parametrize("failure", ["build", "start", "cleanup"])
def test_failure_still_attempts_exact_teardown_and_removes_work(tmp_path, failure):
    env = Environment(failure)
    with pytest.raises(RuntimeError):
        bridge.run(config(tmp_path), provider=env)
    assert env.cleaned
    assert not Path(env.work).exists()


def test_without_docker_nothing_is_copied(tmp_path, monkeypatch):
    def available():
        raise RuntimeError("Docker is not running")

    env = Environment()
    env.available = available
    monkeypatch.setattr(bridge, "scratch_dir", lambda **_: pytest.fail("a folder was made"))
    with pytest.raises(RuntimeError, match="Docker is not running"):
        bridge.run(config(tmp_path), provider=env)


def test_a_cancel_during_the_removal_does_not_stop_it(tmp_path, monkeypatch, capsys):
    env = Environment("build")
    # Only this handler is called: no signal reaches the test process.
    handlers = []
    monkeypatch.setattr(bridge.signal, "signal", lambda _number, handler: handlers.append(handler))
    monkeypatch.setattr(bridge, "DockerProvider", lambda _limits: env)
    monkeypatch.setattr(bridge.DockerProvider, "new_run_id", lambda: "run", raising=False)
    monkeypatch.setattr("sys.stdin", io.StringIO(json.dumps(config(tmp_path))))
    teardown = env.teardown

    def cancelled(state):
        handlers[-1](bridge.signal.SIGTERM, None)
        teardown(state)

    env.teardown = cancelled
    with pytest.raises(SystemExit):
        bridge.main()
    with pytest.raises(RuntimeError, match="cancelled"):
        handlers[0](bridge.signal.SIGTERM, None)
    assert env.cleaned
    assert not Path(env.work).exists()


def test_unsupported_external_auth_is_not_silently_anonymous():
    with pytest.raises(ValueError, match="isolated runtime"):
        bridge.auth_headers({"type": "oauth-client-credentials"})
