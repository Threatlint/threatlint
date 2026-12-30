"""The binaries inside a ZIP-based container (zip, jar, war, apk, ipa, nupkg, whl), read in memory.

Nothing is ever extracted to a path. A member is opened only when it is stored or deflated, the two
methods whose reads zipfile bounds, and inflated only when it is itself an ELF, PE or Mach-O file, only up
to the size the archive states for it, and only while the limits on members, size and ratio hold. An
archive inside the archive is not opened. Every entry that holds bytes is counted: as analysed, as left
out for a reason that is said, or as a file that is no binary.
"""

from __future__ import annotations

import io
import struct
import warnings
import zipfile
import zlib
from collections.abc import Callable, Iterator

from threatlint.kernel.zip_parts import METHODS, PartTooLarge, open_archive, read_part

from . import formats, limits, strings
from .limits import BinaryError

_DAMAGE = (
    zipfile.BadZipFile,
    PartTooLarge,
    RuntimeError,
    ValueError,
    OverflowError,
    EOFError,
    OSError,
    struct.error,
    zlib.error,
)
# One member that cannot be read, or that needs more memory than there is, never ends the scan of the rest.
_UNREADABLE = (*_DAMAGE, MemoryError)
_REASONS = {
    "nested": "{n} archive(s) inside the archive were not opened.",
    "unreadable": "{n} member(s) are encrypted, damaged or packed in a way that is not read.",
    "large": "{n} member(s) are larger than the limit for one member and were not analysed.",
    "ratio": "{n} member(s) state a size far above their packed size and were not inflated.",
    "overlap": "{n} entries share their bytes with another entry and were not read again.",
    "inflated": "{n} member(s) were not analysed because the limit on inflated bytes was reached.",
    "members": "{n} binary member(s) above the limit on members were not analysed.",
    "entries": "{n} entries above the limit on listed entries were not read.",
    "time": "{n} entries were not read because the time for one scan ran out.",
}


class _Quiet(warnings.catch_warnings):
    """zipfile warns on the error stream about entries that overlap; here they are read within the limits."""

    def __enter__(self):
        entered = super().__enter__()
        warnings.simplefilter("ignore")
        return entered


class Archive:
    """One ZIP-based container. ``binaries`` gives its ELF, PE and Mach-O members one at a time; the
    counts and the reasons for what was left out are final when it is used up."""

    def __init__(self, data: bytes) -> None:
        if data.count(b"PK\x01\x02") > limits.MAX_DIRECTORY_ENTRIES:
            raise BinaryError("This archive holds too many entries to read safely.")
        try:
            self._archive = open_archive(io.BytesIO(data))
            self._entries = self._archive.infolist()
        except _DAMAGE as exc:
            raise BinaryError("This ZIP-based file is damaged and cannot be read.") from exc
        self._size = len(data)
        self.listed = self.analysed = self.other = 0
        self.skipped: dict[str, int] = {}
        self._paths: set[str] = set()

    def _skip(self, reason: str, count: int = 1) -> None:
        self.skipped[reason] = self.skipped.get(reason, 0) + count

    def _path(self, name: str) -> str:
        """A member name that is safe to show and that no other member of this archive has."""
        base = strings.clean(name, limits.MAX_MEMBER_PATH) or "_"
        path, number = base, 1
        while path in self._paths:
            number += 1
            path = f"{base}#{number}"
        self._paths.add(path)
        return path

    def binaries(self, proceed: Callable[[], bool] = lambda: True) -> Iterator[tuple[str, bytes]]:
        """(sanitised member path, bytes) of each member that is a binary. proceed is asked before every
        entry; when it answers False the rest is counted as left out for time."""
        inflated = 0
        headers: set[int] = set()  # where the entries read so far start in the archive
        packed = 0  # the bytes those entries state they take up in it
        # A folder holds nothing. An entry that is named like one and holds bytes is a file to a program
        # that unpacks the archive, so it is read like any other member.
        entries = [entry for entry in self._entries if not (entry.is_dir() and not entry.file_size)]
        if len(entries) > limits.MAX_ENTRIES:
            self._skip("entries", len(entries) - limits.MAX_ENTRIES)
            entries = entries[: limits.MAX_ENTRIES]
        for index, entry in enumerate(entries):
            if not proceed():
                self._skip("time", len(entries) - index)
                break
            self.listed += 1
            if not entry.file_size:
                self.other += 1
                continue
            # Entries that are the same bytes, or that together state more packed bytes than the archive
            # holds: the limit on the ratio counts on packed sizes that are true.
            if entry.header_offset in headers or packed + entry.compress_size > self._size:
                self._skip("overlap")
                continue
            headers.add(entry.header_offset)
            packed += entry.compress_size
            try:
                # Before the entry is opened: zipfile inflates all it reads of any other method at once.
                if entry.flag_bits & 0x1 or entry.compress_type not in METHODS:
                    raise zipfile.BadZipFile("encrypted, or packed with a method that is not read")
                with _Quiet(), self._archive.open(entry) as part:
                    kind = formats.detect(part.read(8))
            except _UNREADABLE:
                self._skip("unreadable")
                continue
            if kind == formats.ZIP:
                self._skip("nested")
            elif kind not in formats.BINARIES:
                self.other += 1
            elif self.analysed >= limits.MAX_MEMBERS:
                self._skip("members")
            elif entry.file_size > limits.MAX_MEMBER_BYTES:
                self._skip("large")
            elif (
                entry.file_size >= limits.RATIO_FLOOR_BYTES
                and entry.file_size > limits.MAX_RATIO * max(entry.compress_size, 1)
            ):
                self._skip("ratio")
            elif inflated + entry.file_size > limits.MAX_INFLATED_BYTES:
                self._skip("inflated")
            else:
                try:
                    with _Quiet():
                        content = read_part(self._archive, entry, limits.MAX_MEMBER_BYTES)
                except _UNREADABLE:
                    self._skip("unreadable")
                    continue
                inflated += len(content)
                self.analysed += 1
                # The name as the archive states it: zipfile changes it in a way that depends on the system.
                yield self._path(entry.orig_filename), content

    def limitations(self) -> list[str]:
        """What was left out, and why. A member that is no ELF, PE or Mach-O file is not left out: it is
        listed, and an archive that holds some is analysed in full."""
        return [_REASONS[reason].format(n=count) for reason, count in self.skipped.items()]

    def close(self) -> None:
        self._archive.close()
