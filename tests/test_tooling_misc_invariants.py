"""Feature: repository tooling keeps its privacy gate, deploy contract and hardening in place.

scripts/check-org-references.sh and the .githooks that call it keep organisation terms out of
tracked files, staged changes, commit messages and CI ranges. The post-* hooks rebuild the desktop
app only when asked to; their four copies stay identical, and they are run only in throwaway
folders with a fake node, never in a real checkout. scripts/update-app-server.sh,
scripts/clean-app-server.sh, the nginx and systemd files and .dockerignore carry the production
deploy's safety checks. The organisation check runs the real script with Git Bash or a POSIX bash
against a throwaway Git repository with a synthetic blocklist; the deploy files are only read, never
run, except the cleanup script and the update script's parts for the lock, the units and the
cleanup, which run on throwaway files with stand-ins for docker, systemctl, flock and install.
"""

import base64
import json
import os
import re
import shutil
import subprocess
import time
from pathlib import Path

import pytest
from helpers.shell import find_bash as _bash

ROOT = Path(__file__).resolve().parents[1]
CHECK = ROOT / "scripts" / "check-org-references.sh"
HOOKS = ROOT / ".githooks"
UPDATE = ROOT / "scripts" / "update-app-server.sh"
CLEAN = ROOT / "scripts" / "clean-app-server.sh"
NGINX = ROOT / "deploy" / "nginx"
SERVICE = ROOT / "deploy" / "threatlint-web.service"
CLEANUP_SERVICE = ROOT / "deploy" / "threatlint-cleanup.service"
CLEANUP_TIMER = ROOT / "deploy" / "threatlint-cleanup.timer"
TERM = "acme-widgets"
OTHER = "globex"
SYNC_HOOKS = ["post-checkout", "post-commit", "post-merge", "post-rewrite"]


BASH = _bash()
GIT = shutil.which("git")
NEEDS_SHELL = pytest.mark.skipif(
    BASH is None or GIT is None,
    reason="needs bash (Git Bash on Windows) and git to run the hook and check scripts",
)


def _encoded(term):
    return base64.b64encode(term.encode()).decode()


def _env(tmp_path):
    config = tmp_path / "gitconfig"
    config.write_text(
        "[user]\n\tname = Tooling Test\n\temail = tooling@example.invalid\n"
        "[commit]\n\tgpgsign = false\n[core]\n\tautocrlf = false\n"
        "[init]\n\tdefaultBranch = main\n",
        encoding="utf-8",
    )
    env = {
        "PATH": os.environ.get("PATH", ""),
        "HOME": str(tmp_path),
        "GIT_CONFIG_GLOBAL": str(config),
        "GIT_CONFIG_NOSYSTEM": "1",
    }
    for name in ("SYSTEMROOT", "TEMP", "TMP", "COMSPEC"):
        if name in os.environ:
            env[name] = os.environ[name]
    return env


def _git(repo, env, *args):
    return subprocess.run(
        [GIT, "-C", str(repo), *args],
        capture_output=True,
        text=True,
        env=env,
        timeout=60,
        check=True,
    ).stdout


def _write(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(text.encode("utf-8"))


@pytest.fixture
def repo(tmp_path):
    """A throwaway repository whose .org-blocklist names two synthetic terms, base64-encoded."""
    env = _env(tmp_path)
    work = tmp_path / "repo"
    work.mkdir()
    _git(work, env, "init", "-q")
    blocklist = f"# Base64 ERE per line\n{_encoded(TERM)}\n{_encoded(OTHER)}\n"
    _write(work / ".org-blocklist", blocklist)
    _write(work / "README.md", "clean text\n")
    _git(work, env, "add", "-A")
    _git(work, env, "commit", "-q", "-m", "initial")
    return work, env


def _check(repo_and_env, *args):
    work, env = repo_and_env
    return subprocess.run(
        [BASH, CHECK.as_posix(), *args],
        cwd=work,
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        env=env,
        timeout=60,
    )


@NEEDS_SHELL
@pytest.mark.parametrize("text", [TERM, TERM.upper(), f"see {OTHER} docs"])
def test_given_a_tracked_file_naming_a_blocked_term_when_tree_mode_runs_then_it_fails(repo, text):
    work, env = repo
    _write(work / "src" / "notes.txt", f"line one\n{text}\n")
    _git(work, env, "add", "-A")

    result = _check(repo, "tree")

    assert result.returncode == 1
    assert "Organization reference found (tracked files)" in result.stderr


@NEEDS_SHELL
def test_given_only_clean_tracked_files_when_tree_mode_runs_then_it_passes(repo):
    result = _check(repo, "tree")

    assert result.returncode == 0
    assert "Organization reference found" not in result.stderr


@NEEDS_SHELL
def test_given_a_staged_addition_naming_a_term_when_staged_mode_runs_then_it_fails(repo):
    work, env = repo
    _write(work / "config.py", f"ORG = '{TERM}'\n")
    _git(work, env, "add", "config.py")

    result = _check(repo, "staged")

    assert result.returncode == 1
    assert "Organization reference found (staged changes)" in result.stderr


@NEEDS_SHELL
def test_given_a_staged_removal_of_a_term_when_staged_mode_runs_then_it_passes(repo):
    work, env = repo
    _write(work / "old.txt", f"{TERM}\n")
    _git(work, env, "add", "old.txt")
    _git(work, env, "commit", "-q", "-m", "seed")
    (work / "old.txt").unlink()
    _git(work, env, "add", "-A")

    result = _check(repo, "staged")

    assert result.returncode == 0


@NEEDS_SHELL
def test_given_a_commit_message_naming_a_term_when_message_mode_runs_then_it_fails(repo, tmp_path):
    message = tmp_path / "COMMIT_EDITMSG"
    _write(message, f"Add the {TERM.title()} connector\n")

    result = _check(repo, "message", message.as_posix())

    assert result.returncode == 1
    assert "Organization reference found (commit message)" in result.stderr


@NEEDS_SHELL
def test_given_a_term_only_in_a_comment_line_when_message_mode_runs_then_it_passes(repo, tmp_path):
    message = tmp_path / "COMMIT_EDITMSG"
    _write(message, f"Add a connector\n# {TERM} appears only in git's comment block\n")

    result = _check(repo, "message", message.as_posix())

    assert result.returncode == 0


@NEEDS_SHELL
@pytest.mark.parametrize(
    ("message", "body", "where"),
    [
        (f"Support {TERM}", "clean\n", "message of"),
        ("Add a file", f"value = '{OTHER}'\n", "diff of"),
    ],
)
def test_given_a_range_with_a_term_when_range_mode_runs_then_it_names_the_commit(
    repo, message, body, where
):
    work, env = repo
    base = _git(work, env, "rev-parse", "HEAD").strip()
    _write(work / "added.txt", body)
    _git(work, env, "add", "added.txt")
    _git(work, env, "commit", "-q", "-m", message)
    head = _git(work, env, "rev-parse", "HEAD").strip()

    result = _check(repo, "range", f"{base}..{head}")

    assert result.returncode == 1
    assert f"Organization reference found ({where} {head})" in result.stderr


@NEEDS_SHELL
def test_given_a_clean_range_when_range_mode_runs_then_it_passes(repo):
    work, env = repo
    base = _git(work, env, "rev-parse", "HEAD").strip()
    _write(work / "added.txt", "clean\n")
    _git(work, env, "add", "added.txt")
    _git(work, env, "commit", "-q", "-m", "Clean change")

    result = _check(repo, "range", f"{base}..HEAD")

    assert result.returncode == 0


# Defect, pinned as it is today: a new file whose name carries a term passes the pre-commit
# (staged mode drops "+++" header lines) but fails CI range mode, which keeps them.
@NEEDS_SHELL
def test_given_a_term_only_in_a_new_file_name_when_checked_then_staged_passes_and_range_fails(
    repo,
):
    work, env = repo
    base = _git(work, env, "rev-parse", "HEAD").strip()
    _write(work / f"{TERM}.txt", "clean\n")
    _git(work, env, "add", "-A")

    staged = _check(repo, "staged")
    _git(work, env, "commit", "-q", "-m", "Add a file")
    ranged = _check(repo, "range", f"{base}..HEAD")

    assert staged.returncode == 0
    assert ranged.returncode == 1
    assert "diff of" in ranged.stderr


@NEEDS_SHELL
@pytest.mark.parametrize("args", [[], ["everything"]])
def test_given_an_unknown_mode_when_the_check_runs_then_it_prints_usage_and_exits_2(repo, args):
    result = _check(repo, *args)

    assert result.returncode == 2
    assert "usage:" in result.stderr


# A broken base64 tool, a mangled or emptied file, or one entry that no longer decodes must stop
# the gate with an error rather than switch it off or drop that term.
@NEEDS_SHELL
@pytest.mark.parametrize(
    "blocklist",
    [
        "# broken\n!!!!\n",
        f"# one bad entry\n{_encoded(OTHER)}\n!!!!\n",
        f"# partly valid\n{_encoded(TERM)}!!\n",
        "# only comments\n",
        "",
        None,
    ],
    ids=["all-bad", "one-bad", "trailing-garbage", "comments-only", "empty", "missing"],
)
def test_given_a_blocklist_that_does_not_decode_when_tree_mode_runs_then_it_fails_closed(
    repo, blocklist
):
    work, env = repo
    if blocklist is None:
        (work / ".org-blocklist").unlink()
    else:
        _write(work / ".org-blocklist", blocklist)
    _write(work / "leak.txt", f"{TERM}\n")
    _git(work, env, "add", "-A")

    result = _check(repo, "tree")

    assert result.returncode == 2
    assert "blocklist" in result.stderr
    assert TERM not in result.stderr


@NEEDS_SHELL
def test_given_the_pre_commit_hook_when_a_term_is_staged_then_the_commit_is_refused(repo):
    work, env = repo
    (work / "scripts").mkdir()
    shutil.copy2(CHECK, work / "scripts" / "check-org-references.sh")
    _write(work / "config.py", f"ORG = '{TERM}'\n")
    _git(work, env, "add", "config.py")

    result = subprocess.run(
        [BASH, (HOOKS / "pre-commit").as_posix()],
        cwd=work,
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        env=env,
        timeout=60,
    )

    assert result.returncode == 1
    assert "staged changes" in result.stderr


@NEEDS_SHELL
def test_given_the_commit_msg_hook_when_the_message_names_a_term_then_it_is_refused(repo, tmp_path):
    work, env = repo
    (work / "scripts").mkdir()
    shutil.copy2(CHECK, work / "scripts" / "check-org-references.sh")
    message = tmp_path / "MSG"
    _write(message, f"{OTHER} support\n")

    result = subprocess.run(
        [BASH, (HOOKS / "commit-msg").as_posix(), message.as_posix()],
        cwd=work,
        capture_output=True,
        encoding="utf-8",
        errors="replace",
        env=env,
        timeout=60,
    )

    assert result.returncode == 1
    assert "commit message" in result.stderr


def test_given_the_real_blocklist_when_read_then_every_entry_is_strict_base64():
    lines = (ROOT / ".org-blocklist").read_text(encoding="utf-8").splitlines()
    entries = [line for line in lines if line and not line.startswith("#")]

    assert entries
    for entry in entries:
        assert base64.b64decode(entry, validate=True)


@NEEDS_SHELL
@pytest.mark.parametrize("hook", SYNC_HOOKS)
@pytest.mark.parametrize("skip", ["1", None])
def test_given_skip_or_no_node_modules_when_a_post_hook_runs_then_no_sync_starts(repo, hook, skip):
    work, env = repo
    if shutil.which("node", path=env.get("PATH")) is None:
        # Without node the hook exits at "command -v node", which would mask either guard.
        pytest.skip("needs node on PATH so that only the guard under test can stop the sync")
    if skip:
        env = {**env, "THREATLINT_SKIP_DESKTOP_SYNC": skip}
        (work / "web" / "node_modules").mkdir(parents=True)

    result = subprocess.run(
        [BASH, (HOOKS / hook).as_posix()],
        cwd=work,
        capture_output=True,
        text=True,
        env=env,
        timeout=60,
    )

    assert result.returncode == 0
    assert not (work / "web" / "release").exists()


def test_given_the_four_post_hooks_when_read_as_bytes_then_they_are_identical():
    # One file copied four times, with no shared script (owner decision, 2026-12-04).
    first, *others = [(HOOKS / hook).read_bytes() for hook in SYNC_HOOKS]

    assert first.startswith(b"#!/bin/sh\n")
    assert others == [first] * len(others), "change all four .githooks/post-* files together"


def _hook_env(tmp_path):
    """A hook environment with no inherited repository and no skip, and a fake node first on PATH.

    The fake node records its working folder and arguments, then exits at once. The real one must
    never run here: `node scripts/desktop-sync.cjs ensure` rebuilds the desktop app.
    """
    env = _env(tmp_path)
    for name in ("GIT_DIR", "GIT_WORK_TREE", "GIT_INDEX_FILE", "THREATLINT_SKIP_DESKTOP_SYNC"):
        env.pop(name, None)
    env["GIT_CEILING_DIRECTORIES"] = str(tmp_path)
    fakes = tmp_path / "fake-bin"
    fakes.mkdir()
    record = (tmp_path / "node-argv").as_posix()
    node = fakes / "node"
    node.write_text(
        f"#!/bin/sh\nprintf '%s|%s\\n' \"${{PWD##*/}}\" \"$*\" > '{record}.tmp'\n"
        f"mv '{record}.tmp' '{record}'\nexit 0\n",
        encoding="utf-8",
        newline="\n",
    )
    node.chmod(0o755)
    env["PATH"] = str(fakes) + os.pathsep + env["PATH"]
    return env


def _node_is_the_fake(env, cwd):
    found = subprocess.run(
        [BASH, "-c", "command -v node"],
        cwd=cwd,
        capture_output=True,
        text=True,
        env=env,
        timeout=60,
    )
    return found.returncode == 0 and found.stdout.strip().endswith("/fake-bin/node")


def _run_hook(hook, cwd, env):
    return subprocess.run(
        [BASH, hook.as_posix()],
        cwd=cwd,
        stdin=subprocess.DEVNULL,
        capture_output=True,
        text=True,
        env=env,
        timeout=60,
    )


@NEEDS_SHELL
@pytest.mark.parametrize("hook", SYNC_HOOKS)
def test_given_node_modules_and_node_when_a_post_hook_runs_then_the_sync_starts_in_the_background(
    tmp_path, hook
):
    env = _hook_env(tmp_path)
    work = tmp_path / "repo"
    work.mkdir()
    _git(work, env, "init", "-q")
    (work / ".githooks").mkdir()
    shutil.copy2(HOOKS / hook, work / ".githooks" / hook)
    (work / "web" / "node_modules").mkdir(parents=True)
    _write(work / "web" / "scripts" / "desktop-sync.cjs", "// harmless fake for the hook test\n")
    if not _node_is_the_fake(env, work):
        pytest.skip(
            "bash does not resolve node to the fake first on PATH; the real node must not run"
        )

    result = _run_hook(work / ".githooks" / hook, work, env)

    assert result.returncode == 0, result.stderr
    record = tmp_path / "node-argv"
    log = work / "web" / "release" / "desktop-sync.log"
    deadline = time.monotonic() + 30
    while not (record.exists() and log.exists()) and time.monotonic() < deadline:
        time.sleep(0.05)
    assert log.exists()
    assert record.read_text(encoding="utf-8") == "web|scripts/desktop-sync.cjs ensure\n"


@NEEDS_SHELL
@pytest.mark.parametrize("hook", SYNC_HOOKS)
def test_given_a_folder_outside_any_repository_when_a_post_hook_runs_then_it_exits_0(
    tmp_path, hook
):
    env = _hook_env(tmp_path)
    plain = tmp_path / "plain"
    (plain / "web" / "node_modules").mkdir(parents=True)
    copied = tmp_path / "hooks" / hook
    copied.parent.mkdir()
    shutil.copy2(HOOKS / hook, copied)

    result = _run_hook(copied, plain, env)

    # post-checkout's exit status becomes git checkout's, so a failed rev-parse must still exit 0.
    assert result.returncode == 0
    assert not (plain / "web" / "release").exists()
    assert not (tmp_path / "node-argv").exists()


@pytest.mark.skipif(GIT is None, reason="needs git to read the index modes")
def test_given_the_hooks_and_scripts_when_indexed_then_they_are_executable_with_lf_endings():
    names = [f".githooks/{hook}" for hook in ["commit-msg", "pre-commit", *SYNC_HOOKS]]
    names += [f"scripts/{path.name}" for path in (CHECK, UPDATE, CLEAN)]
    listed = subprocess.run(
        [GIT, "-C", str(ROOT), "ls-files", "-s", "--", *names],
        capture_output=True,
        text=True,
        timeout=60,
        check=True,
    ).stdout
    modes = {line.split("\t")[1]: line.split()[0] for line in listed.splitlines()}

    assert modes == {name: "100755" for name in names}
    for name in names:
        data = (ROOT / name).read_bytes()
        assert data.startswith(b"#!")
        assert b"\r\n" not in data, name


def test_given_gitattributes_when_read_then_every_file_is_normalised_to_lf():
    lines = (ROOT / ".gitattributes").read_text(encoding="utf-8").splitlines()

    assert "* text=auto eol=lf" in lines


def _update_lines():
    return UPDATE.read_text(encoding="utf-8").splitlines()


def _index_of(lines, fragment):
    found = [number for number, line in enumerate(lines) if fragment in line]
    assert found, fragment
    return found[0]


def test_given_the_update_script_when_read_then_the_release_must_be_a_full_sha_on_main():
    lines = _update_lines()

    sha_check = _index_of(lines, '[[ "$RELEASE" =~ ^[0-9a-f]{40}$ ]] || die')
    ancestor = _index_of(lines, 'merge-base --is-ancestor "$RELEASE" origin/main || die')
    checkout = _index_of(lines, 'checkout --quiet --detach "$RELEASE"')

    assert lines[0] == "#!/usr/bin/env bash"
    assert "set -Eeuo pipefail" in lines
    assert sha_check < ancestor < checkout


def test_given_the_update_script_when_node_is_fetched_then_its_sha256_is_checked_before_unpack():
    lines = _update_lines()

    verify = _index_of(lines, 'sha256sum -c -) || die "Node.js checksum mismatch"')
    unpack = _index_of(lines, 'tar -xJf "$TMP/$TARBALL"')

    assert verify < unpack
    assert 'grep " $TARBALL\\$" SHASUMS256.txt' in lines[verify]


def test_given_the_update_script_when_dependencies_install_then_lifecycle_scripts_never_run():
    installs = [line for line in _update_lines() if "npm --prefix" in line and " ci " in line]

    assert len(installs) == 2
    for line in installs:
        assert "--ignore-scripts" in line
        assert "--omit=dev" in line


def test_given_the_update_script_when_the_release_fails_then_rollback_is_armed_first():
    lines = _update_lines()

    armed = _index_of(lines, "trap rollback ERR")
    deploy = lines.index("deploy")
    health = _index_of(lines, 'healthy || { echo "Health check failed for $RELEASE"; rollback; }')
    marker = _index_of(lines, 'has no *-Shell exposure entry"; rollback; }')
    disarmed = len(lines) - 1 - lines[::-1].index("trap - ERR")

    assert armed < deploy < health < marker < disarmed
    assert 'cp -p "$ENV_BACKUP" "$ENV_FILE"' in "\n".join(lines)


def _rollback_body(lines):
    start = lines.index("rollback() {")
    end = lines.index("}", start)
    return [line.strip() for line in lines[start + 1 : end]]


def test_given_a_failed_release_when_rollback_runs_then_commit_deps_and_env_are_restored():
    body = _rollback_body(_update_lines())

    stop = body.index('systemctl stop "$SERVICE"')
    env = body.index('cp -p "$ENV_BACKUP" "$ENV_FILE"')
    commit = body.index('git -C "$APP" checkout --quiet --detach "$PREVIOUS"')
    deps = body.index(
        'PATH=$SYS_PATH npm --prefix "$APP/web" ci --omit=dev --ignore-scripts --no-audit --no-fund'
    )
    unit = body.index("restore_unit")
    containers = body.index("remove_profile_containers")
    start = body.index('systemctl start "$SERVICE"')

    assert body[:2] == ["set +e", "trap - ERR"]
    assert stop < env < unit < commit < deps < containers < start
    assert body[-1] == "exit 1"


def _function(lines, name):
    start = lines.index(f"{name}() {{")
    return lines[start : lines.index("}", start) + 1]


# Git Bash cannot give a folder a mode.
MAKES_THE_LOCK_FOLDER = 'install() { [ "$*" = "-d -m 0700 run" ] && mkdir -p run; }'


def _run_script(lines, cwd, *args):
    # From a file: Git Bash cuts an argument off after 8 KB.
    _write(cwd / "script.sh", "\n".join(lines))
    return subprocess.run(
        [BASH, "script.sh", *args],
        cwd=cwd,
        capture_output=True,
        text=True,
        env=_env(cwd),
        timeout=60,
    )


@NEEDS_SHELL
@pytest.mark.parametrize("changed", [True, False])
def test_given_a_release_when_its_unit_is_installed_then_only_a_changed_one_and_a_rollback_undoes_it(
    tmp_path, changed
):
    lines = _update_lines()
    new, old = "[Service]\nTasksMax=infinity\n", "[Service]\nUser=before\n"
    unit = tmp_path / "system" / "threatlint-web.service"
    drop_in = tmp_path / "system" / "threatlint-web.service.d" / "override.conf"
    _write(tmp_path / "app" / "deploy" / "threatlint-web.service", new)
    _write(unit, old if changed else new)
    _write(drop_in, "[Service]\nNice=5\n")
    script = [
        "set -Eeuo pipefail",
        "APP=app SERVICE=threatlint-web UNIT_FILE=system/threatlint-web.service",
        'UNIT_BACKUP="$UNIT_FILE.bak-now"',
        'systemctl() { echo "systemctl $*"; }',
        # Only root can give a file to root.
        'install() { [ "$*" = "-o root -g root -m 0644 $7 $8" ] && cp "$7" "$8"; }',
        *_function(lines, "install_unit"),
        *_function(lines, "restore_unit"),
        "install_unit",
        'cat "$UNIT_FILE"',
        "restore_unit",
    ]

    result = _run_script(script, tmp_path)

    assert result.returncode == 0, result.stderr
    assert new in result.stdout
    assert result.stdout.count("systemctl daemon-reload") == (2 if changed else 0)
    assert unit.read_text(encoding="utf-8") == (old if changed else new)
    assert drop_in.read_text(encoding="utf-8") == "[Service]\nNice=5\n"
    assert len(list(unit.parent.iterdir())) == (3 if changed else 2)


def test_given_the_update_script_when_deploying_then_the_unit_of_the_release_is_there_at_the_start():
    lines = _update_lines()
    body = [line.strip() for line in _function(lines, "deploy")]

    checkout = body.index('git -C "$APP" checkout --quiet --detach "$RELEASE"')
    assert checkout < body.index("install_unit")
    assert lines.index("deploy") < lines.index('systemctl start "$SERVICE"')
    assert f"UNIT_FILE=/etc/systemd/system/{SERVICE.name}" in lines


def test_given_the_update_script_when_deploying_then_web_env_is_backed_up_before_the_trap():
    lines = _update_lines()

    previous = lines.index('PREVIOUS="$(git -C "$APP" rev-parse HEAD)"')
    backup = lines.index('cp -p "$ENV_FILE" "$ENV_BACKUP"')
    armed = lines.index("trap rollback ERR")

    assert previous < backup < armed


def test_given_the_update_script_when_preflight_runs_then_root_and_clean_tree_come_first():
    lines = _update_lines()

    root = lines.index('[ "$(id -u)" -eq 0 ] || die "run as root (sudo -i)"')
    lock = _index_of(lines, "flock -w 60 9 || die")
    clean = _index_of(lines, '[ -z "$(git -C "$APP" status --porcelain --untracked-files=no)" ]')
    fetch = lines.index('git -C "$APP" fetch --quiet origin main')
    first_change = _index_of(lines, "git config --global --add safe.directory")

    assert "|| die" in lines[clean]
    assert root < lock < first_change < clean < fetch


@NEEDS_SHELL
@pytest.mark.parametrize("free", [True, False])
def test_given_a_cleanup_when_an_update_starts_then_it_is_stopped_and_the_lock_must_be_free(
    tmp_path, free
):
    lines = _update_lines()
    start = _index_of(lines, 'systemctl stop "$CLEANUP.service"')
    script = [
        "set -Eeuo pipefail",
        "CLEANUP=threatlint-cleanup LOCK_DIR=run",
        *[line for line in lines if line.startswith("die() ")],
        # Before the first update that installs it, there is no such service to stop.
        'systemctl() { echo "systemctl $*"; return 5; }',
        MAKES_THE_LOCK_FOLDER,
        f'flock() {{ echo "flock $*"; {"true" if free else "false"}; }}',
        *lines[start : _index_of(lines, "flock -w 60 9") + 1],
        "echo updating",
    ]

    result = _run_script(script, tmp_path)

    expected = ["systemctl stop threatlint-cleanup.service", "flock -w 60 9"]
    assert result.stdout.split("\n")[:2] == expected
    assert ("updating" in result.stdout) is free
    assert result.returncode == (0 if free else 1), result.stderr


CLEANUP_STEPS = ["cleanup", "install", "daemon-reload", "enable", "restart"]


@NEEDS_SHELL
@pytest.mark.parametrize(
    ("failing", "previous"),
    [("", ""), *[(step, "threatlint-profile:before") for step in ["", *CLEANUP_STEPS]]],
)
def test_given_a_deployed_release_when_its_cleanup_or_timer_fails_then_the_release_stays(
    tmp_path, failing, previous
):
    lines = _update_lines()
    after = len(lines) - 1 - lines[::-1].index("trap - ERR")
    _write(
        tmp_path / "app" / "scripts" / "clean-app-server.sh",
        f'#!/usr/bin/env bash\necho "cleanup $*"\n[ "{failing}" != cleanup ]\n',
    )
    (tmp_path / "app" / "scripts" / "clean-app-server.sh").chmod(0o755)
    script = [
        "set -Eeuo pipefail",
        f"APP=app CLEANUP=threatlint-cleanup PREVIOUS_IMAGE={previous} FAILING={failing}",
        "exec 9>lock",
        'rollback() { echo "rolled back"; exit 1; }',
        "trap rollback ERR",
        'log() { echo "$*"; }',
        'install() { echo "install $*"; [ "$FAILING" != install ]; }',
        # The timer starts the cleanup at once, and that finds the lock of this update.
        'systemctl() { echo "systemctl $*"; [ "$1" != restart ] || ! { : >&9; } 2>/dev/null ||',
        '  echo "still locked"; [ "$1" != "$FAILING" ]; }',
        *_function(lines, "install_cleanup"),
        *lines[after : lines.index('log "Done"') + 1],
    ]

    result = _run_script(script, tmp_path)

    commands = [
        f"cleanup --after-update {previous or 'threatlint-profile:local'}",
        "install -o root -g root -m 0644 app/deploy/threatlint-cleanup.service "
        "app/deploy/threatlint-cleanup.timer /etc/systemd/system/",
        "systemctl daemon-reload",
        "systemctl enable threatlint-cleanup.timer",
        "systemctl restart threatlint-cleanup.timer",
    ]
    # The timer is installed after a failed cleanup too; its own failed step ends the installation.
    done = CLEANUP_STEPS.index(failing) + 1 if failing not in ("", "cleanup") else len(commands)
    printed = result.stdout.splitlines()
    assert result.returncode == 0, result.stderr
    assert printed[-1] == "Done"
    ran = [line for line in printed if line.startswith(("cleanup ", "install ", "systemctl "))]
    assert ran == commands[:done]
    assert "still locked" not in printed
    assert sum("the release is deployed" in line for line in printed) == (1 if failing else 0)


def _clean(tmp_path, *args, web_env="", images=(), lists=True, free=True, more=()):
    """Runs the real cleanup script; images are (name, id) pairs, the newest first as Docker lists them.

    more: lines of the script that come after the stand-ins.
    """
    _write(tmp_path / "web.env", f"THREATLINT_PROFILE_NAMESPACE={NAMESPACE}\n{web_env}")
    _write(tmp_path / "images", "".join(f"{name} {image}\n" for name, image in images))
    _write(tmp_path / "calls", "")
    text = CLEAN.read_text(encoding="utf-8")
    for real, throwaway in {
        "ENV_FILE=/etc/threatlint-web/web.env": "ENV_FILE=web.env",
        "LOCK_DIR=/run/threatlint-cleanup": "LOCK_DIR=run",
    }.items():
        assert text.count(f"\n{real}\n") == 1
        text = text.replace(real, throwaway)
    script = [
        "id() { echo 0; }",
        MAKES_THE_LOCK_FOLDER,
        f"flock() {{ {'true' if free else 'false'}; }}",
        "docker() {",
        '  echo "$*" >>calls',
        '  case "$1 $2" in',
        f'    "images threatlint-profile") cat images; {"true" if lists else "false"} ;;',
        '    "image rm") ;;',
        '    "volume ls") cat volumes 2>/dev/null || true ;;',
        '    "ps "* | "run "* | "rm "*) profile_docker "$@" ;;',
        '    *) echo "Total reclaimed space: 0B" ;;',
        "  esac",
        "}",
        *more,
        text,
    ]
    result = _run_script(script, tmp_path, *args)
    calls = (tmp_path / "calls").read_text(encoding="utf-8").splitlines()
    removed = [call.removeprefix("image rm ") for call in calls if call.startswith("image rm ")]
    others = [call for call in calls if not call.startswith(("image rm ", "images "))]
    return result, removed, others


NAMESPACE = "made-up"
CACHE = "builder prune --all --force --filter until=168h"
VOLUMES = "volume ls --quiet"
UNNAMED = "image prune --force --filter label=dev.threatlint.release"


def _named(*tags):
    return [(f"threatlint-profile:{tag}", f"sha256:{tag}") for tag in tags]


@NEEDS_SHELL
@pytest.mark.parametrize(
    ("current", "args", "images", "removed"),
    [
        pytest.param("b", [], _named("b", "a", "z"), ["z"], id="one-version-back"),
        pytest.param("b", [], _named("failed", "b", "a", "z"), ["failed", "z"], id="failed-build"),
        pytest.param("a", [], _named("c", "b", "a"), ["b"], id="current-is-the-oldest"),
        pytest.param("b", [], _named("b"), [], id="nothing-old"),
        pytest.param(
            "b",
            [],
            [("threatlint-profile:b", "sha256:b"), ("threatlint-profile:again", "sha256:b")]
            + _named("a"),
            [],
            id="two-names-for-one-image",
        ),
        pytest.param(
            "b",
            [],
            _named("b", "a") + [("threatlint-profile:<none>", "sha256:z")],
            ["sha256:z"],
            id="without-a-tag",
        ),
        pytest.param("", [], _named("new", "local", "a", "z"), ["new", "z"], id="image-not-set"),
        pytest.param(
            "c",
            ["--after-update", "threatlint-profile:a"],
            _named("c", "failed", "a"),
            ["failed"],
            id="after-an-update",
        ),
        pytest.param(
            "c",
            ["--after-update", "threatlint-profile:c"],
            _named("c", "b", "a"),
            ["a"],
            id="after-the-same-release-again",
        ),
    ],
)
def test_given_old_images_when_the_server_is_cleaned_then_the_current_and_one_back_stay(
    tmp_path, current, args, images, removed
):
    web_env = f'THREATLINT_PROFILE_IMAGE="threatlint-profile:{current}"\n' if current else ""

    # An update holds the lock itself, so only a run of its own needs it free.
    result, gone, others = _clean(tmp_path, *args, web_env=web_env, images=images, free=not args)

    assert result.returncode == 0, result.stderr
    assert gone == [name if ":" in name else f"threatlint-profile:{name}" for name in removed]
    # No second question about an image: its error or another form of the ID would remove one to keep.
    # The operator does not wait for the profiles during an update.
    assert others == [UNNAMED, CACHE, *([] if args else [VOLUMES])]


@NEEDS_SHELL
@pytest.mark.parametrize(
    ("current", "images", "lists"),
    [
        pytest.param("missing", _named("b", "a", "z"), True, id="not-listed"),
        pytest.param("b", [("threatlint-profile:b", ""), *_named("a", "z")], True, id="no-id"),
        pytest.param("b", _named("b", "a", "z"), False, id="list-failed"),
    ],
)
def test_given_an_unknown_current_image_when_the_server_is_cleaned_then_no_image_goes(
    tmp_path, current, images, lists
):
    web_env = f"THREATLINT_PROFILE_IMAGE=threatlint-profile:{current}\n"

    result, gone, others = _clean(tmp_path, web_env=web_env, images=images, lists=lists)

    # The run fails, so systemctl --failed shows it; all else is cleaned all the same.
    assert result.returncode == 1
    assert gone == []
    assert others == [CACHE, VOLUMES]


@NEEDS_SHELL
@pytest.mark.parametrize(
    ("web_env", "free", "said"),
    [("THREATLINT_PROFILE_MODE=process\n", True, "'process'"), ("", False, "is running")],
    ids=["no-docker-profiles", "update-running"],
)
def test_given_nothing_to_clean_or_an_update_when_the_cleanup_runs_then_it_leaves_docker_alone(
    tmp_path, web_env, free, said
):
    result, gone, others = _clean(
        tmp_path, web_env=web_env, images=_named("local", "b", "a"), free=free
    )

    assert result.returncode == 0, result.stderr
    assert said in result.stdout
    assert gone == others == []


def _profile(number, namespace=NAMESPACE):
    return f"threatlint-{namespace}-{number:08x}-0000-4000-8000-000000000000"


# Stand-ins for the programs of the profiles' part. A container is a file with its label ("ours", or "gateway" for a
# Workbench) and its state. What happens to one while it runs is the file acts/<name>.
PROFILE_DOCKER = r"""
mkdir -p containers
shuf() { sort; }
sleep() { :; }
timeout() { echo "timeout $1 $2 $3" >>calls; shift 3; "$@"; }
becomes() { echo "$1 $2" >"containers/$name"; }
profile_docker() {
  local name label="" wanted="" said="" owner state
  case "$1" in
    ps)
      [ ! -e silent ] || return 1
      while [ $# -gt 0 ]; do
        case "$1" in name=*) wanted="${1#name=^/}" ;; label=*) label=ours ;; *State*) said=state ;; esac
        shift
      done
      name="${wanted%\$}"
      [ -e "containers/$name" ] || return 0
      read -r owner state <"containers/$name"
      if [ -n "$label" ] && [ "$owner" != ours ]; then return 0; fi
      if [ -n "$said" ]; then echo "$state"; else echo "id-$name"; fi ;;
    rm) rm "containers/${3#id-}" ;;
    run)
      case " $* " in *" --entrypoint "*) return "$(cat probe)" ;; esac
      name="$3"
      [ ! -e "containers/$name" ] || return 125
      becomes ours exited
      . "acts/$name" ;;
  esac
}
"""
CLEANED = "return 0"


def _clean_profiles(tmp_path, acts, *, before=None, probe=0, more=(), **options):
    """Cleans the profiles of acts, { name: what happens while its container runs }; before are containers there."""
    for name, act in acts.items():
        _write(tmp_path / "acts" / name, f"{act}\n")
    for name, container in (before or {}).items():
        _write(tmp_path / "containers" / name, f"{container}\n")
    _write(tmp_path / "volumes", "".join(f"{name}\n" for name in acts))
    _write(tmp_path / "probe", str(probe))
    result, _, calls = _clean(
        tmp_path, images=_named("local"), more=[PROFILE_DOCKER, *more], **options
    )
    left = {
        path.name: path.read_text(encoding="utf-8").strip()
        for path in (tmp_path / "containers").iterdir()
    }
    outcomes = re.findall(r"^ *(\d+ (?:cleaned|in use|left|failed).*)$", result.stdout, re.M)
    assert not re.search(r"[0-9a-f]{8}-[0-9a-f]{4}-", result.stdout + result.stderr)  # nobody named
    # Saved data is only ever listed, and a container is removed by its id, so never another of the same name.
    assert [call for call in calls if call.startswith("volume ")] in ([], [VOLUMES])
    assert all(call.startswith("rm -f id-") for call in calls if call.startswith("rm "))
    return result, outcomes, left, calls


def _cleaned_names(calls):
    return [call.split()[2] for call in calls if call.startswith("run --name ")]


@NEEDS_SHELL
@pytest.mark.parametrize(
    ("act", "before", "outcome", "left"),
    [
        pytest.param(CLEANED, None, "1 cleaned up", None, id="cleaned"),
        pytest.param(CLEANED, "ours exited", "1 cleaned up", None, id="left-by-a-killed-run"),
        pytest.param(
            CLEANED,
            "gateway running",
            "1 in use: its own Workbench does it",
            "gateway running",
            id="workbench-runs",
        ),
        pytest.param(
            'rm "containers/$name"; return 137',
            None,
            "1 in use again",
            None,
            id="person-comes-back",
        ),
        pytest.param(
            "becomes ours removing; return 137",
            None,
            "1 in use again",
            None,
            id="person-comes-back-and-the-disk-is-busy",
        ),
        pytest.param(
            "becomes gateway running; return 137",
            None,
            "1 in use again",
            "gateway running",
            id="their-workbench-runs-by-now",
        ),
        pytest.param(
            "becomes gateway running; return 125",
            None,
            "1 in use again",
            "gateway running",
            id="workbench-was-faster",
        ),
        # Process 1 takes no polite signal, so a time limit ends with the code of a removed container.
        pytest.param(
            "becomes ours running; return 137",
            None,
            "1 failed: not done after 10 minutes",
            None,
            id="too-slow",
        ),
        pytest.param("return 137", None, "1 failed: exit code 137", None, id="out-of-memory"),
        pytest.param("return 1", None, "1 failed: exit code 1", None, id="unreadable-home"),
        pytest.param(
            'rm "containers/$name"; return 125', None, "1 failed: exit code 125", None, id="refused"
        ),
        pytest.param(
            "touch silent; return 1",
            None,
            "1 failed: Docker does not answer",
            "ours exited",
            id="silent",
        ),
    ],
)
def test_given_a_profile_when_the_server_is_cleaned_then_a_workbench_goes_first_and_a_failure_shows(
    tmp_path, act, before, outcome, left
):
    name = _profile(1)

    result, outcomes, containers, _ = _clean_profiles(
        tmp_path, {name: act}, before={name: before} if before else {}
    )

    assert outcomes == [outcome]
    assert containers == ({name: left} if left else {})
    # systemctl --failed shows a failure, and nothing else.
    assert result.returncode == (1 if "failed" in outcome else 0), result.stderr


@NEEDS_SHELL
def test_given_many_volumes_when_the_server_is_cleaned_then_only_this_servers_profiles_are_mounted(
    tmp_path,
):
    ours = [_profile(1), _profile(2), _profile(3)]
    others = [
        "threatlint-database",
        _profile(4, "made-up-2"),
        _profile(5, "made"),
        f"{_profile(6)}-net",
        f"copy-{_profile(7)}",
        _profile(8).replace("-4000-", "-1000-"),
        _profile(9).upper(),
    ]

    result, outcomes, _, calls = _clean_profiles(
        tmp_path, {ours[0]: "return 1", **dict.fromkeys([*ours[1:], *others], CLEANED)}
    )

    # One that fails does not keep the others from their turn. Images and build cache come first.
    assert _cleaned_names(calls) == ours
    assert outcomes == ["2 cleaned up", "1 failed: exit code 1"]
    assert result.returncode == 1
    assert calls.index(CACHE) < calls.index(VOLUMES)


@NEEDS_SHELL
@pytest.mark.parametrize(
    ("options", "said", "code"),
    [
        pytest.param({"probe": 1}, "is of a release that cannot do this", 0, id="older-image"),
        pytest.param({"probe": 125}, "does not start", 1, id="no-image"),
        pytest.param(
            {"web_env": "THREATLINT_PROFILE_NAMESPACE=.*\n"},
            "THREATLINT_PROFILE_NAMESPACE in web.env is missing or invalid",
            1,
            id="no-namespace",
        ),
        pytest.param({"more": ["SECONDS=2700"]}, "2 left for a later run", 0, id="out-of-time"),
    ],
)
def test_given_profiles_cannot_be_cleaned_when_the_cleanup_runs_then_it_says_so_and_mounts_none(
    tmp_path, options, said, code
):
    result, _, _, calls = _clean_profiles(
        tmp_path, dict.fromkeys([_profile(1), _profile(2)], CLEANED), **options
    )

    assert said in result.stdout + result.stderr
    assert _cleaned_names(calls) == []
    assert result.returncode == code, result.stderr


@NEEDS_SHELL
def test_given_a_profile_is_cleaned_when_an_update_stops_the_cleanup_then_its_container_goes_too(
    tmp_path,
):
    names = [_profile(1), _profile(2)]
    stopped = "becomes ours running; kill -TERM $$; return 137"

    result, outcomes, containers, calls = _clean_profiles(tmp_path, dict.fromkeys(names, stopped))

    # To be stopped is no failure, and the next run goes on.
    assert result.returncode == 0, result.stderr
    assert outcomes == []
    assert containers == {}
    assert _cleaned_names(calls) == names[:1]


@NEEDS_SHELL
def test_given_a_profile_when_it_is_cleaned_then_the_container_has_no_more_than_a_workbench(
    tmp_path,
):
    name = _profile(1)
    _, _, _, calls = _clean_profiles(tmp_path, {name: CLEANED})
    limit, run = calls[calls.index(next(c for c in calls if c.startswith("timeout "))) :][:2]
    words = run.split()
    gateway = (ROOT / "web" / "lib" / "profile-workers.cjs").read_text(encoding="utf-8")
    start = gateway.index("function containerArguments(")
    worker = re.findall(r"['`]([^'`]*)['`]", gateway[start : gateway.index("image,\n  ];", start)])

    def options(arguments, flag):
        return [arguments[at + 1] for at, word in enumerate(arguments) if word == flag]

    def value(arguments, flag):
        (only,) = options(arguments, flag)
        return only

    # The name and the home that the gateway gives this profile, or two could write in one home.
    assert "const containerOf = id => `threatlint-${namespace}-${id}`;" in gateway
    assert "const volume = name;" in gateway
    assert value(words, "--name") == name
    assert value(words, "--mount") == value(worker, "--mount").replace("${volume}", name)
    for flag in ("--read-only", "--cap-drop=ALL"):
        assert flag in words and flag in worker, flag
    for flag in ("--security-opt", "--oom-score-adj"):
        assert value(words, flag) == value(worker, flag), flag
    for flag in ("--pids-limit", "--cpus"):
        assert int(value(words, flag)) <= int(value(worker, flag)), flag
    size = re.compile(r"size=(\d+)m")
    ours, theirs = value(words, "--tmpfs"), value(worker, "--tmpfs")
    assert size.sub("", ours) == size.sub("", theirs)
    assert int(size.search(ours)[1]) <= int(size.search(theirs)[1])
    # A Workbench has 2 GB at least; the same number twice means no swap.
    assert "environmentLimit(key, undefined, 16, parent, 2)" in gateway
    assert value(words, "--memory") == value(words, "--memory-swap") == "1g"
    assert value(words, "--network") == "none"
    assert value(words, "--pull") == "never"  # a missing image must not come from a registry
    # User, home and state folder are those of the image. Marks in the home need the program to be process 1.
    assert options(words, "--env") == ["THREATLINT_PROFILE_WORKER=1"]
    assert not {"--user", "-u", "--init", "--privileged", "--volume", "-v"} & set(words)
    assert words[-3:] == ["threatlint-profile:local", "node", "web/profile-cleanup.cjs"]
    # The last profile ends within the hour that the service has.
    script = CLEAN.read_text(encoding="utf-8")
    last = int(re.search(r"^PROFILES_UNTIL=(\d+)$", script, re.M)[1])
    assert _unit_settings(CLEANUP_SERVICE, "Service")["TimeoutStartSec"] == ["1h"]
    assert last + int(limit.split()[-1]) + 60 < 3600


def test_given_the_update_script_when_it_checks_the_release_then_the_workbench_still_matches():
    text = UPDATE.read_text(encoding="utf-8")
    marker = re.search(r"grep \"\$NEW_IMAGE\" -c '([^']+)' (\S+)", text)
    health = re.search(r"^HEALTH_URL=http://127\.0\.0\.1:(\d+)(/\S+)$", text, re.M)
    server = (ROOT / "web" / "web-server.cjs").read_text(encoding="utf-8")

    assert marker.group(1) == 'data-view="twoshell"'
    assert marker.group(2) == "/app/web/public/index.html"
    index = (ROOT / "web" / "public" / "index.html").read_text(encoding="utf-8")
    assert marker.group(1) in index
    assert health.groups() == ("3000", "/healthz")
    assert "app.get('/healthz'," in server
    assert "Number(process.env.PORT || 3000)" in server
    assert "--header 'Host: app.threatlint.dev'" in text


def test_given_the_service_unit_when_it_starts_then_it_runs_the_web_server_the_update_checks():
    unit = SERVICE.read_text(encoding="utf-8")

    assert "ExecStart=/usr/bin/env node /opt/threatlint/current/web/web-server.cjs" in unit
    assert (ROOT / "web" / "web-server.cjs").is_file()
    assert "proxy_pass http://127.0.0.1:3000;" in (NGINX / "threatlint-web.conf").read_text(
        encoding="utf-8"
    )


def _unit_settings(path, wanted):
    settings = {}
    section = None
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.startswith("["):
            section = line.strip("[]")
        elif "=" in line and section == wanted and not line.startswith("#"):
            key, value = line.split("=", 1)
            settings.setdefault(key, []).append(value)
    return settings


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("NoNewPrivileges", "true"),
        ("ProtectSystem", "strict"),
        ("ProtectHome", "true"),
        ("PrivateTmp", "true"),
        ("UMask", "0077"),
        ("LimitCORE", "0"),
        ("StateDirectoryMode", "0700"),
        ("ReadWritePaths", "/var/lib/threatlint-web"),
        ("User", "threatlint-web"),
        # Every running profile has a Docker client in the unit: people are not limited by it.
        ("TasksMax", "infinity"),
    ],
)
def test_given_the_systemd_unit_when_parsed_then_the_service_is_sandboxed_and_not_limited_in_people(
    key, value
):
    assert _unit_settings(SERVICE, "Service")[key] == [value]


def test_given_the_cleanup_units_when_parsed_then_it_runs_every_other_day_and_after_each_start():
    timer = _unit_settings(CLEANUP_TIMER, "Timer")

    assert timer["OnBootSec"] == ["30min"]
    assert timer["OnUnitActiveSec"] == ["2d"]
    assert _unit_settings(CLEANUP_TIMER, "Install") == {"WantedBy": ["timers.target"]}
    assert CLEANUP_TIMER.stem == CLEANUP_SERVICE.stem


def test_given_the_cleanup_service_when_parsed_then_it_is_sandboxed_and_shares_the_update_lock():
    service = _unit_settings(CLEANUP_SERVICE, "Service")
    script = f"/opt/threatlint/current/{CLEAN.relative_to(ROOT).as_posix()}"
    lock = f"LOCK_DIR=/run/{CLEANUP_SERVICE.stem}"

    assert service["Type"] == ["oneshot"]
    assert service["ExecStart"] == [script]
    # A release from before the script skips the run instead of failing it.
    assert service["ExecCondition"] == [f"/usr/bin/test -x {script}"]
    for key in ("NoNewPrivileges", "PrivateTmp", "ProtectHome"):
        assert service[key] == ["true"], key
    assert service["ProtectSystem"] == ["strict"]
    # Without the folder of the lock an update and a cleanup could run at the same time.
    assert service["RuntimeDirectory"] == [CLEANUP_SERVICE.stem]
    assert service["RuntimeDirectoryMode"] == ["0700"]
    assert service["RuntimeDirectoryPreserve"] == ["yes"]
    for path in (UPDATE, CLEAN):
        assert lock in path.read_text(encoding="utf-8").splitlines(), path.name


def _log_format(text):
    match = re.search(r"log_format threatlint_web ((?:'[^']*'\s*)+);", text)
    return "".join(re.findall(r"'([^']*)'", match.group(1)))


def test_given_the_nginx_access_log_when_formatted_then_query_strings_are_never_logged():
    text = (NGINX / "threatlint-web.conf").read_text(encoding="utf-8")
    fmt = _log_format(text)

    assert "$uri" in fmt
    for variable in ("$request ", '$request"', "$request_uri", "$args", "$query_string", "$arg_"):
        assert variable not in fmt, variable
    assert "access_log /var/log/nginx/threatlint-web.access.log threatlint_web;" in text


def test_given_the_nginx_proxy_when_it_forwards_then_the_proxy_header_is_cleared():
    text = (NGINX / "threatlint-web.conf").read_text(encoding="utf-8")
    tls_server = text[text.index("listen 443 ssl;") :]

    assert 'proxy_set_header Proxy "";' in tls_server
    assert "server_tokens off;" in tls_server
    assert "ssl_protocols TLSv1.2 TLSv1.3;" in tls_server


def _nginx_directives(text):
    """Each directive of an nginx file as (name, arguments), comments dropped, blocks flattened."""
    lines = [line for line in text.splitlines() if not line.lstrip().startswith("#")]
    statements = re.split(r"[;{}]", "\n".join(lines))
    return [(words[0], words[1:]) for words in (s.split() for s in statements) if words]


def _tls_server(text):
    return text[text.index("listen 443 ssl;") :]


def _site_parts():
    """threatlint-web.conf split into what precedes the TLS server (map, log format, port 80) and it."""
    text = (NGINX / "threatlint-web.conf").read_text(encoding="utf-8")
    tls = _tls_server(text)
    return {"before-tls": text[: -len(tls)], "tls": tls}


# Only the TLS server serves the application. The HTTP-only file answers 503 to everything but the ACME
# challenge, the port-80 server only redirects, and the default server drops the connection.
@pytest.mark.parametrize(
    ("name", "part"),
    [
        ("threatlint-web.conf", "before-tls"),
        ("threatlint-web.http.conf", None),
        ("default-server.conf", None),
    ],
)
def test_given_a_server_that_does_not_serve_the_app_when_read_then_no_directive_compresses(
    name, part
):
    text = _site_parts()[part] if part else (NGINX / name).read_text(encoding="utf-8")
    directives = _nginx_directives(text)

    assert directives
    assert not [d for d, _ in directives if d.startswith("gzip")]


def _gzip_settings():
    found = {}
    for name, args in _nginx_directives(_site_parts()["tls"]):
        if name.startswith("gzip"):
            assert name not in found, f"{name} is set twice"
            found[name] = args
    return found


@pytest.mark.parametrize(
    ("directive", "value"),
    [
        ("gzip", ["on"]),
        ("gzip_comp_level", ["5"]),
        ("gzip_min_length", ["1024"]),
        ("gzip_vary", ["on"]),
        ("gzip_proxied", ["any"]),
        ("gzip_types", ["text/css", "text/javascript", "image/svg+xml"]),
    ],
)
def test_given_the_tls_server_when_read_then_each_gzip_directive_has_its_value(directive, value):
    assert _gzip_settings()[directive] == value


def test_given_the_tls_server_when_read_then_no_other_gzip_directive_is_set():
    assert sorted(_gzip_settings()) == sorted(
        ["gzip", "gzip_comp_level", "gzip_min_length", "gzip_vary", "gzip_proxied", "gzip_types"]
    )


# API answers carry tokens next to reflected input (BREACH), an event stream stalls when compressed,
# text/html is compressed by nginx whatever the list says, and the rest is already compressed.
@pytest.mark.parametrize(
    "media_type",
    [
        "application/json",
        "application/problem+json",
        "application/json-patch+json",
        "application/x-www-form-urlencoded",
        "text/event-stream",
        "text/plain",
        "text/csv",
        "text/markdown",
        "text/html",
        "*",
        "image/png",
        "image/jpeg",
        "video/mp4",
        "application/pdf",
        "application/zip",
        "application/gzip",
        "font/woff2",
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    ],
)
def test_given_the_gzip_types_when_read_then_an_excluded_type_is_absent(media_type):
    assert media_type not in _gzip_settings()["gzip_types"]


def test_given_the_tls_server_when_read_then_the_comment_says_why_json_is_left_out():
    comments = " ".join(
        line.strip().lstrip("# ")
        for line in _site_parts()["tls"].splitlines()
        if line.strip().startswith("#")
    )

    for words in ("application/json", "BREACH", "text/html", "deploy-compression-pins.test.cjs"):
        assert words in comments, words


STATIC_TYPES = ROOT / "web" / "tests" / "fixtures" / "deploy" / "static-content-types.json"
# Static types the pages load that are compressed already; nginx must not spend time on them.
ALREADY_COMPRESSED = {"image/png"}


def test_given_the_pages_static_types_when_compared_then_every_text_type_is_in_gzip_types():
    """The fixture is checked against the live Workbench and gateway answers by
    web/tests/deploy-compression-pins.test.cjs, so a renamed or new static type fails here."""
    pages = json.loads(STATIC_TYPES.read_text(encoding="utf-8"))
    served = {
        content_type.split(";")[0].strip()
        for page in pages.values()
        for content_type in page.values()
    }
    gzip_types = _gzip_settings()["gzip_types"]

    assert "text/html" in served
    text_types = served - {"text/html"} - ALREADY_COMPRESSED
    assert sorted(text_types) == sorted(gzip_types)
    assert not ALREADY_COMPRESSED & set(gzip_types)


# The site file's directives in order with their arguments, compression aside: what precedes the TLS
# server (the WebSocket upgrade map, the log format, and the HTTP server with the ACME root and the
# redirect target), then the TLS server with the WebSocket upgrade and unbuffered proxying. "default"
# and "''" are the two entries of the map block. Arguments are joined with single spaces.
SITE_DIRECTIVES = [
    "map $http_upgrade $threatlint_connection",
    "default upgrade",
    "'' close",
    "log_format threatlint_web '$remote_addr [$time_local] \"$request_method $uri $server_protocol\" ' "
    "'$status $body_bytes_sent \"$http_user_agent\"'",
    "server",
    "listen 80",
    "listen [::]:80",
    "server_name app.threatlint.dev",
    "location ^~ /.well-known/acme-challenge/",
    "root /var/www/letsencrypt",
    "default_type text/plain",
    "try_files $uri =404",
    "location /",
    "return 301 https://app.threatlint.dev$request_uri",
    "server",
]
TLS_DIRECTIVES = [
    "listen 443 ssl",
    "listen [::]:443 ssl",
    "server_name app.threatlint.dev",
    "server_tokens off",
    "ssl_certificate /etc/letsencrypt/live/app.threatlint.dev/fullchain.pem",
    "ssl_certificate_key /etc/letsencrypt/live/app.threatlint.dev/privkey.pem",
    "ssl_protocols TLSv1.2 TLSv1.3",
    "access_log /var/log/nginx/threatlint-web.access.log threatlint_web",
    "client_max_body_size 40m",
    "location /",
    "proxy_pass http://127.0.0.1:3000",
    "proxy_http_version 1.1",
    "proxy_set_header Host $host",
    "proxy_set_header X-Real-IP $remote_addr",
    "proxy_set_header Upgrade $http_upgrade",
    "proxy_set_header Connection $threatlint_connection",
    'proxy_set_header Proxy ""',
    "proxy_read_timeout 3600s",
    "proxy_send_timeout 3600s",
    "proxy_buffering off",
    # The upload of one binary: a larger body, passed on as it arrives and never kept in a file.
    "location ~* ^/api/binary-scans/?$",
    "client_max_body_size 110m",
    "proxy_request_buffering off",
    # The name of the file is in the address: no request line of an upload is in the error log.
    "error_log /var/log/nginx/error.log crit",
    "proxy_pass http://127.0.0.1:3000",
    "proxy_http_version 1.1",
    "proxy_set_header Host $host",
    "proxy_set_header X-Real-IP $remote_addr",
    # What the gateway asks of a proxy before it takes a binary (web/lib/gateway/worker-proxy.cjs).
    "proxy_set_header X-Threatlint-Unbuffered 1",
    'proxy_set_header Proxy ""',
    "proxy_read_timeout 3600s",
    "proxy_send_timeout 3600s",
    "proxy_buffering off",
]


def test_given_the_site_file_when_compression_is_set_aside_then_every_directive_keeps_its_order():
    text = (NGINX / "threatlint-web.conf").read_text(encoding="utf-8")
    kept = [(d, args) for d, args in _nginx_directives(text) if not d.startswith("gzip")]
    tls = [
        " ".join([d, *args])
        for d, args in _nginx_directives(_tls_server(text))
        if not d.startswith("gzip")
    ]

    assert [" ".join([d, *args]) for d, args in kept] == SITE_DIRECTIVES + TLS_DIRECTIVES
    assert tls == TLS_DIRECTIVES


def test_given_an_unknown_host_when_nginx_answers_then_it_drops_the_connection():
    lines = [
        line.strip()
        for line in (NGINX / "default-server.conf").read_text(encoding="utf-8").splitlines()
    ]

    listens = [line for line in lines if line.startswith("listen ")]
    assert len(listens) == 4
    assert all("default_server" in line for line in listens)
    assert "server_name _;" in lines
    assert "ssl_reject_handshake on;" in lines
    assert "return 444;" in lines


# An approximation of Docker's matcher for the plain and "**/" patterns used here; the literal
# patterns are asserted as well so the pin does not rest on the matcher alone.
def _docker_ignored(path, patterns):
    for pattern in patterns:
        escaped = re.escape(pattern).replace(r"\*\*/", "(?:.*/)?").replace(r"\*", "[^/]*")
        if re.fullmatch(f"{escaped}(?:/.*)?", path):
            return True
    return False


@pytest.mark.parametrize(
    "path",
    [
        ".env",
        ".env.production",
        "web/.env",
        "web/.env.local",
        "deploy/tls/server.pem",
        "keys/signing.key",
        "web/auth.json",
        "a/b/credentials.json",
        ".git/config",
        "web/node_modules/x/index.js",
    ],
)
def test_given_a_secret_bearing_path_when_the_image_builds_then_it_is_outside_the_context(path):
    lines = (ROOT / ".dockerignore").read_text(encoding="utf-8").splitlines()
    patterns = [line.strip() for line in lines if line.strip() and not line.startswith("#")]

    assert not [line for line in patterns if line.startswith("!")]
    assert _docker_ignored(path, patterns)


def test_given_the_dockerignore_when_read_then_the_secret_patterns_are_listed_literally():
    lines = (ROOT / ".dockerignore").read_text(encoding="utf-8").splitlines()
    patterns = {line.strip() for line in lines}
    expected = {".git", ".env", ".env.*", "**/.env", "**/.env.*", "**/*.pem", "**/*.key"}
    expected |= {"**/auth.json", "**/credentials.json", "**/node_modules"}

    assert expected <= patterns


def test_given_the_dockerignore_matcher_when_a_shipped_file_is_checked_then_it_is_kept():
    lines = (ROOT / ".dockerignore").read_text(encoding="utf-8").splitlines()
    patterns = [line.strip() for line in lines if line.strip() and not line.startswith("#")]

    assert not _docker_ignored("web/web-server.cjs", patterns)
    assert not _docker_ignored("web/profile-cleanup.cjs", patterns)
    assert not _docker_ignored("src/threatlint/cli.py", patterns)
