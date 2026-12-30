"""Analyse one compiled binary, or the binaries in one ZIP-based container, and report what was found.

The file is only parsed: it is never run, loaded, written to disk or handed to another program, and no
reference to its bytes is kept in the result.
"""

from __future__ import annotations

import hashlib
import os
import re
import stat
import struct
import time
from datetime import datetime, timezone

from threatlint import __version__
from threatlint.security_scanner.normalize import SEVERITIES, sort_findings
from threatlint.security_scanner.snapshot import ScannerCancelled

from . import checks, elf, formats, limits, macho, pe, strings
from .archive import Archive
from .limits import MAX_BINARY_BYTES, BinaryError

__all__ = ["MAX_BINARY_BYTES", "BinaryError", "display_name", "scan_bytes", "scan_file"]

ENGINE = "threatlint-binary"
NOT_A_BINARY = "This file is not an ELF, PE, Mach-O or ZIP-based binary."
_PARSERS = {formats.ELF: elf.parse, formats.PE: pe.parse, formats.MACHO: macho.parse}
# What a parser must never let out. Each one checks its own bounds; this is the second line.
_SLIPS = (struct.error, IndexError, OverflowError, MemoryError, RecursionError, UnicodeError)
_ROUNDS = 8  # of cleaning a name; the second one changes nothing unless the first uncovered a match
_REDACTED = (
    "(redacted)"  # in a name: made of characters a name may hold, and no value of any pattern
)


def display_name(name: object) -> str:
    """The name of the file as it is shown: its last path part, cleaned as text from a binary is, a
    plain set of characters, 200 long. The name of a name that is shown is that name again, and
    cleaning it changes nothing, so a result that is checked again keeps its name and the paths that
    start with it. A name that no round settles is not shown."""
    shown = re.split(r"[\\/]", str(name or ""))[-1]
    for _round in range(_ROUNDS):
        cleaned = strings.clean(shown, limits.MAX_NAME).replace(strings.REDACTED, _REDACTED)
        again = re.sub(r"[^\w.() -]", "_", cleaned, flags=re.ASCII)
        if again == shown:
            break
        shown = again
    else:
        shown = ""
    return shown or "binary"


def scan_file(path: str | os.PathLike, *, cancel=None) -> dict:
    """The result for the file at path. It is read up to the limit and never changed or deleted."""
    try:
        with open(path, "rb") as handle:
            if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
                raise BinaryError("Choose a file, not a folder or a device.")
            data = handle.read(limits.MAX_BINARY_BYTES + 1)
    except OSError as exc:
        raise BinaryError("This file cannot be read.") from exc
    return scan_bytes(data, os.path.basename(os.fspath(path)), cancel=cancel)


def scan_bytes(data: bytes, name: str, *, cancel=None) -> dict:
    """The result envelope for a binary held in memory. cancel is a threading.Event or a function that
    answers True when the scan must stop; ScannerCancelled is raised then. BinaryError when the file is
    empty, too large, of no known kind, or too damaged to read."""
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise BinaryError("The binary must be given as bytes.")
    data = bytes(data)
    if not data:
        raise BinaryError("This file is empty.")
    if len(data) > limits.MAX_BINARY_BYTES:
        megabytes = limits.MAX_BINARY_BYTES // (1024 * 1024)
        raise BinaryError(f"This file is larger than {megabytes} MB, the limit for one binary.")
    kind = formats.detect(data)
    if kind == formats.UNKNOWN:
        raise BinaryError(NOT_A_BINARY)
    run = _Run(display_name(name), cancel)
    members = {"listed": 0, "analysed": 0, "skipped": 0}
    if kind == formats.ZIP:
        subject = {"architecture": "", "bits": 0, "kind": "archive"}
        box = Archive(data)
        try:
            for member, content in box.binaries(run.proceed):
                run.member(content, f"{run.name}!{member}")
                del content
        finally:
            box.close()
        members = {
            "listed": box.listed,
            "analysed": box.analysed - run.damaged,
            "skipped": sum(box.skipped.values()) + run.damaged,
        }
        run.limitations += box.limitations()
    else:
        subject = run.binary(data, run.name)
    return run.envelope(
        {
            "name": run.name,
            "sha256": hashlib.sha256(data).hexdigest(),
            "bytes": len(data),
            "format": kind,
            **subject,
        },
        members,
    )


class _Run:
    """One scan: what its binaries added up to, its clock, and its way to stop."""

    def __init__(self, name: str, cancel) -> None:
        self.name = name
        self.hardening: list[dict] = []
        self.components: list[dict] = []
        self.findings: list[dict] = []
        self.limitations: list[str] = []
        self.damaged = 0  # members of an archive that could not be read
        self._paths: set[str] = set()
        self._cancel = cancel
        self._deadline = time.monotonic() + limits.TIME_BUDGET_SECONDS

    def proceed(self) -> bool:
        """False when the time for one scan is used up; ScannerCancelled when the scan was stopped."""
        cancel = self._cancel
        if cancel is not None and (cancel.is_set() if hasattr(cancel, "is_set") else cancel()):
            raise ScannerCancelled("The binary analysis was cancelled.")
        return time.monotonic() < self._deadline

    def member(self, data: bytes, path: str) -> None:
        """A binary inside an archive: one that cannot be read is a limitation, not the end of the scan."""
        try:
            self.binary(data, path)
        except BinaryError:
            self.damaged += 1
            self.limitations.append(f"{path} is damaged and was not analysed.")

    def binary(self, data: bytes, path: str) -> dict:
        """Analyse one ELF, PE or Mach-O file; the architecture, word size and kind it states."""
        kind = formats.detect(data)
        if kind == formats.MACHO_FAT:
            return self._universal(data, path)
        if kind not in _PARSERS:
            raise BinaryError(NOT_A_BINARY)
        try:
            facts = _PARSERS[kind](data)
            found = checks.assess(facts, data, self._unique(path), self.name)
        except _SLIPS as exc:
            raise BinaryError(limits.CUT_SHORT) from exc
        self.hardening += found.hardening
        self.components += found.components
        self.findings += found.findings
        self.limitations += found.limitations
        return {
            "architecture": facts["architecture"],
            "bits": facts["bits"],
            "kind": facts["kind"],
        }

    def _universal(self, data: bytes, path: str) -> dict:
        parts, notes = macho.slices(data)
        self.limitations += notes
        subjects = []
        for index, (architecture, offset, size) in enumerate(parts):
            if not self.proceed() and index:  # the first slice is always analysed
                self.limitations.append(
                    f"{len(parts) - index} slice(s) of {path} were not analysed because the time "
                    "for one scan ran out."
                )
                break
            part = f"{path}!{architecture}"
            try:
                if formats.detect(data[offset : offset + 4]) != formats.MACHO:
                    raise BinaryError(NOT_A_BINARY)
                subjects.append(self.binary(data[offset : offset + size], part))
            except BinaryError:
                self.limitations.append(f"{part} is damaged and was not analysed.")
        if not subjects:
            raise BinaryError("This universal Mach-O file holds no slice that can be read.")
        widths = {subject["bits"] for subject in subjects}
        return {
            "architecture": ",".join(subject["architecture"] for subject in subjects),
            "bits": widths.pop() if len(widths) == 1 else 0,
            "kind": subjects[0]["kind"],
        }

    def _unique(self, path: str) -> str:
        """path, or path#2 and so on when this scan already reported under it: one finding per rule and path."""
        unique, number = path, 1
        while unique in self._paths:
            number += 1
            unique = f"{path}#{number}"
        self._paths.add(unique)
        return unique

    def envelope(self, subject: dict, members: dict) -> dict:
        findings = list({item["id"]: item for item in reversed(self.findings)}.values())
        limit_reached = len(findings) > limits.MAX_FINDINGS
        findings = sort_findings(findings)[: limits.MAX_FINDINGS]
        notes = list(dict.fromkeys(self.limitations))
        if (
            len(self.hardening) > limits.MAX_HARDENING
            or len(self.components) > limits.MAX_COMPONENTS
        ):
            notes.append(
                "The hardening table or the component list is longer than the limit and was cut."
            )
        if limit_reached:
            notes.append("Finding budget reached; additional findings were omitted.")
        notes = notes[: limits.MAX_LIMITATIONS]
        partial = bool(notes)
        return {
            "schemaVersion": 1,
            "kind": "binary-scan",
            "status": "partial" if partial else "completed",
            "observedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "subject": subject,
            "hardening": self.hardening[: limits.MAX_HARDENING],
            "components": self.components[: limits.MAX_COMPONENTS],
            "findings": findings,
            "coverage": {
                "status": "partial" if partial else "complete",
                "members": members,
                "limits": {
                    "maxBytes": limits.MAX_BINARY_BYTES,
                    "maxMembers": limits.MAX_MEMBERS,
                    "maxFindings": limits.MAX_FINDINGS,
                },
                "findingLimitReached": limit_reached,
                "limitations": notes,
            },
            "summary": {
                severity: sum(item["severity"] == severity for item in findings)
                for severity in SEVERITIES
            },
            "engine": {"id": ENGINE, "version": __version__},
        }
