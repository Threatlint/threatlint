"""JSON CLI shared by Workbench and trusted CI workflows."""

from __future__ import annotations

import contextlib
import json
import sys
import signal

from .engines import ENGINE_IDS
from .fixes import apply_fix, propose_fix
from .scan import scan_repository
from .snapshot import ScannerError, ScannerCancelled


def add_security_scanner_parser(sub, *, model_arguments=None, connect=None):
    """`threatlint security-scanner`. model_arguments adds the provider flags `threatlint run` uses and
    connect(args) resolves the provider for --model-scan; cli supplies both, and without connect the model scan
    is refused."""
    parser = sub.add_parser(
        "security-scanner", help="Scan SAST, dependency hygiene, secrets, and infrastructure"
    )
    parser.add_argument("action", choices=("scan", "propose", "apply"))
    parser.add_argument("--repo", default=".")
    parser.add_argument("--engine", action="append", choices=ENGINE_IDS, default=[])
    parser.add_argument(
        "--confirm", action="store_true", help="Apply a reviewed, snapshot-bound plan from stdin"
    )
    parser.add_argument(
        "--model-scan",
        action="store_true",
        help="With scan, also run the model code scan (`threatlint code-scan`) and merge its non-deterministic "
        "findings and its engine card into the result",
    )
    if model_arguments is not None:
        model_arguments(parser)
    parser.add_argument(
        "--passes",
        type=int,
        help="With --model-scan, independent model passes over the same snapshot (1 to 5, default 1)",
    )
    parser.add_argument(
        "--check",
        action="append",
        default=[],
        metavar="ID",
        help="With --model-scan, examine only this check; repeat for more (default: every check, see "
        "`threatlint code-scan --list-checks`)",
    )
    parser.set_defaults(integration_handler=cmd_security_scanner, model_connection=connect)


@contextlib.contextmanager
def _progress():
    """stdout goes to stderr; the closing newline keeps a later error on a line of its own."""
    with contextlib.redirect_stdout(sys.stderr):
        try:
            yield
        finally:
            print()


# The model flags without a default; --provider and --base-url always hold a value.
MODEL_ONLY = ("model", "api_key", "daybreak_blue", "bedrock_region", "foundry_resource")


def _model_scan(args):
    """None without --model-scan, else the function that adds the model scan to a scan result. Every refusal
    (ScannerError) and the provider resolution happen here, before any scanning. Once the deterministic scan
    has run its result is never lost: a failed model pass, and a model scan that cannot run at all, leave a
    partial or failed "ai-code-scan" card in it. What the resolution and the model runners print goes to
    stderr: stdout holds only the result."""
    passes = getattr(args, "passes", None)
    checks = getattr(args, "check", None) or []
    if not getattr(args, "model_scan", False):
        if checks or passes is not None or any(getattr(args, name, None) for name in MODEL_ONLY):
            raise ScannerError(
                "--check, --passes and the model flags (--model, --api-key, --daybreak-blue, "
                "--bedrock-region, --foundry-resource) need --model-scan"
            )
        return None
    if args.action != "scan":
        raise ScannerError("--model-scan runs with the scan action only")
    # Lazy: code_scan imports this package.
    from threatlint import code_scan

    passes = 1 if passes is None else passes
    code_scan.selection(checks, passes)
    connect = getattr(args, "model_connection", None)
    with _progress():
        connected = connect(args) if connect is not None else None
    if connected is None:
        raise ScannerError("The model provider cannot be used; nothing was scanned")
    run_pass, provenance = connected

    def guarded(system_prompt, message):
        try:
            return run_pass(system_prompt, message)
        except (ScannerCancelled, code_scan.CodeScanError, RuntimeError):
            # Cancellation ends the scan; code_scan.scan counts the other two as a failed pass.
            raise
        except Exception as exc:
            # Whatever else a runner raises is a failed pass, not a lost scan.
            raise RuntimeError(str(exc)) from exc

    def failed(number, exc):
        print(f"Model pass {number} failed: {exc}")

    def add(base):
        with _progress():
            try:
                return code_scan.merge(
                    base,
                    code_scan.scan(
                        args.repo,
                        guarded,
                        passes=passes,
                        checks=checks,
                        provenance=provenance,
                        on_failure=failed,
                    ),
                )
            except ScannerError:
                # Nothing to scan, or the repository changed under the scan. The reason is not shown:
                # merge words its refusals for `code-scan --merge`, a flag this command does not have.
                print("The model code scan could not run; the deterministic result is kept.")
        return code_scan.merge(
            base,
            code_scan.not_run(base["binding"], passes=passes, checks=checks, provenance=provenance),
        )

    return add


def cmd_security_scanner(args):
    def stop(_signum, _frame):
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        raise ScannerCancelled("Security scanner cancelled")

    previous_signal = signal.signal(signal.SIGTERM, stop)
    try:
        add_model_scan = _model_scan(args)
        if args.action == "scan":
            result = scan_repository(args.repo, engines=args.engine)
            if add_model_scan is not None:
                result = add_model_scan(result)
        else:
            payload = json.loads(sys.stdin.read(10_000_001))
            if args.action == "propose":
                result = propose_fix(payload["scan"], payload["findingId"])
            else:
                result = apply_fix(
                    payload["plan"],
                    confirm=args.confirm,
                    policy=payload.get("policy"),
                    scan=lambda repo: scan_repository(repo, engines=args.engine),
                )
        print(json.dumps(result))
        return 0
    except (ScannerError, ScannerCancelled, ValueError, KeyError, TypeError, OSError) as exc:
        print(json.dumps({"error": str(exc)}), file=sys.stderr)
        return 1
    finally:
        signal.signal(signal.SIGTERM, previous_signal)
