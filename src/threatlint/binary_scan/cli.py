"""`threatlint binary-scan`: analyse one compiled binary, and export a result as JSON, SARIF, Markdown or PDF.

`scan --file` is for a person and their CI. `scan --stdin` and `export` are the service forms the
Workbench calls: the binary itself, or one JSON object with a result, on standard input, one JSON
document on standard output, and `{"error": "<plain sentence>"}` on standard error with exit code 1.
No error holds bytes or strings of the binary. The analysis modules are imported when a command runs,
so naming the command costs nothing.
"""

from __future__ import annotations

import json
import signal
import sys

HELP = "Analyse a compiled binary for missing hardening, risky code and secrets"
EPILOG = """examples:
  threatlint binary-scan scan --file ./build/server                 # the result as JSON
  threatlint binary-scan scan --file app.apk --format sarif --output app.sarif
  threatlint binary-scan scan --file server.exe --pdf server.pdf --fail-on high

what is read:
  one ELF, PE or Mach-O file, or the binaries inside one ZIP-based container (zip, jar, war, apk, ipa,
  nupkg, whl), up to 100 MB. The file is only parsed: it is never run, loaded, changed or copied.

exit codes:
  0 the analysis finished, 1 it could not be done, 2 a finding meets --fail-on.
"""
FAIL_ON = ("critical", "high", "medium", "low")
# The address space of this process in service mode, where the system has such a limit: 1 GiB.
# One analysis holds the binary once (100 MiB), one archive member or one slice of a universal file
# beside it (a member is 64 MiB, and twice that for a moment while it is inflated; a slice is at
# most the file again), and the strings of the part it is searching (32 MiB of text twice, and up
# to 130 MiB for 500,000 short strings and their places): about 450 MiB at the very most. The whole
# process peaked at 325 MiB for the worst of the 100 MiB files it was measured with. 1 GiB is twice
# the most it can need, so no file within the limits is refused for memory, and it leaves the other
# half of a hosted worker (2 GB of memory, no swap) to the Workbench that holds the upload.
MEMORY_LIMIT_BYTES = 1024 * 1024 * 1024

FAILED = "The binary analysis failed."
NO_MEMORY = "This file needs more memory than one analysis may use."
NO_REQUEST = "The request could not be read."
NO_NAME = "Give --name only with --stdin."
NO_RESULT = "Send one JSON object with the result of a binary analysis in result."
TOO_LARGE_RESULT = "This result is too large to export."


def add_binary_scan_parser(sub) -> None:
    import argparse  # noqa: PLC0415

    parser = sub.add_parser(
        "binary-scan",
        help=HELP,
        epilog=EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    actions = parser.add_subparsers(dest="action", required=True)

    scan = actions.add_parser(
        "scan", help="Analyse one binary, or the binaries inside one ZIP-based container"
    )
    source = scan.add_mutually_exclusive_group(required=True)
    source.add_argument("--file", metavar="PATH", help="The binary to analyse (at most 100 MB)")
    source.add_argument(
        "--stdin",
        action="store_true",
        help="Read the binary itself, as it is, from standard input (at most 100 MB)",
    )
    scan.add_argument(
        "--name",
        metavar="NAME",
        help="With --stdin: the file name to show for the binary (default: binary)",
    )
    scan.add_argument(
        "--format",
        choices=("json", "sarif"),
        default="json",
        help="What to print: the result as JSON (default) or as SARIF 2.1.0",
    )
    scan.add_argument(
        "--output",
        metavar="OUT",
        help="Write the JSON or SARIF to this file instead of printing it",
    )
    scan.add_argument("--pdf", metavar="OUT", help="Also write the report as a PDF to this file")
    scan.add_argument(
        "--fail-on",
        choices=FAIL_ON,
        help="Exit with code 2 when a finding has this severity or a higher one",
    )

    export = actions.add_parser(
        "export",
        help='Turn a result into a download: reads {"result": ...} from standard input and prints '
        "{contentType, filename, encoding, body}",
    )
    export.add_argument(
        "--format",
        choices=("json", "sarif", "markdown", "pdf"),
        required=True,
        help="The format to make",
    )
    parser.set_defaults(integration_handler=cmd_binary_scan)


def _limit_memory() -> None:
    """Lower this process's own address-space limit, so that a file built to exhaust memory ends this
    analysis and not the Workbench beside it. Left alone where the system has no such limit."""
    try:
        import resource  # noqa: PLC0415
    except ImportError:
        return
    try:
        soft, hard = resource.getrlimit(resource.RLIMIT_AS)
        cap = (
            MEMORY_LIMIT_BYTES if hard == resource.RLIM_INFINITY else min(MEMORY_LIMIT_BYTES, hard)
        )
        if soft == resource.RLIM_INFINITY or soft > cap:
            resource.setrlimit(resource.RLIMIT_AS, (cap, hard))
    except (ValueError, OSError):
        pass


def _request(limit: int, too_large: str, error) -> dict:
    """The one JSON object on standard input, read up to limit characters."""
    text = sys.stdin.read(limit + 1)
    if len(text) > limit:
        raise error(too_large)
    try:
        payload = json.loads(text)
    except (ValueError, RecursionError) as exc:
        raise error(NO_REQUEST) from exc
    if not isinstance(payload, dict):
        raise error(NO_REQUEST)
    return payload


def _upload() -> bytes:
    """The binary sent on standard input, as it is: one read of at most one byte more than the limit,
    so the bytes are held once. A longer one is refused by scan_bytes, which says the limit."""
    from . import limits  # noqa: PLC0415

    return sys.stdin.buffer.read(limits.MAX_BINARY_BYTES + 1)


def _write(path: str, content: bytes) -> None:
    from .scan import BinaryError  # noqa: PLC0415

    try:
        with open(path, "wb") as handle:
            handle.write(content)
    except OSError as exc:
        raise BinaryError(
            f"Cannot write {path}: {exc.strerror or 'the file cannot be written'}."
        ) from exc
    print(f"binary-scan: wrote {path}", file=sys.stderr)


def _scan(args) -> int:
    from . import export  # noqa: PLC0415
    from .scan import BinaryError, scan_bytes, scan_file  # noqa: PLC0415

    if args.stdin:
        _limit_memory()
        data = _upload()
        try:
            result = scan_bytes(data, args.name or "")
        finally:
            del data
    elif args.name is not None:
        raise BinaryError(NO_NAME)
    else:
        result = scan_file(args.file)
    document = export.to_sarif(result) if args.format == "sarif" else result
    if args.output:
        _write(args.output, (json.dumps(document, indent=2) + "\n").encode("utf-8"))
    else:
        print(json.dumps(document))
    if args.pdf:
        _write(args.pdf, export.to_pdf(result))
    if args.fail_on:
        from threatlint.code_scan import meets  # noqa: PLC0415

        return 2 if meets(result["findings"], args.fail_on) else 0
    return 0


def _export(args) -> int:
    from . import export  # noqa: PLC0415
    from .scan import BinaryError  # noqa: PLC0415

    payload = _request(export.MAX_RESULT_CHARS + 4096, TOO_LARGE_RESULT, BinaryError)
    if "result" not in payload:
        raise BinaryError(NO_RESULT)
    print(json.dumps(export.export(payload["result"], args.format)))
    return 0


def cmd_binary_scan(args) -> int:
    from threatlint.security_scanner.snapshot import (  # noqa: PLC0415
        ScannerCancelled,
        ScannerError,
    )

    def stop(_signum, _frame):
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
        raise ScannerCancelled("The binary analysis was cancelled.")

    previous_signal = signal.signal(signal.SIGTERM, stop)
    try:
        return _export(args) if args.action == "export" else _scan(args)
    except (ScannerError, ScannerCancelled) as exc:
        # Every sentence these carry is written in this package; none quotes the binary.
        print(json.dumps({"error": str(exc)}), file=sys.stderr)
        return 1
    except MemoryError:
        print(json.dumps({"error": NO_MEMORY}), file=sys.stderr)
        return 1
    except (ValueError, KeyError, TypeError, OSError, RecursionError):
        print(json.dumps({"error": FAILED}), file=sys.stderr)
        return 1
    finally:
        signal.signal(signal.SIGTERM, previous_signal)
