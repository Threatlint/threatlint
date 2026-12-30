"""The printable strings of a binary, and what they tell: secrets, endpoints, components, weak ciphers.

Every string here was written by whoever built the file. ``clean`` is the one way such text gets into a
result: it takes out control and direction characters, redacts what the Guard secret patterns and the
token shapes below match, and cuts the rest to a length. Cleaning a cleaned text changes nothing, so a
result that is checked again keeps its paths. A secret is reported by its pattern, count and place in
the file, never by value.
"""

from __future__ import annotations

import math
import re
from bisect import bisect_right
from collections import Counter
from functools import lru_cache

from threatlint.security_scanner.normalize import redacted

from . import limits

# Control characters, and the characters that reorder or hide text (written as escapes on purpose).
_UNSEEN = re.compile(
    "[\x00-\x1f\x7f-\x9f\u061c\u180e\u200b-\u200f\u2028-\u202f\u2060-\u206f\ufeff\ufff9-\ufffb]"
)
_SEPARATOR = (
    "\n\x00\n"  # between two strings: no pattern below, and no Guard pattern, matches across it
)
_CREDENTIALS = re.compile(
    r"(?<![A-Za-z0-9+.-])([A-Za-z][A-Za-z0-9+.-]{1,15})://"
    r"[^\s/:@\x00]{1,64}:[^\s/@\x00]{1,128}@([A-Za-z0-9._\[\]-]{1,253})"
)
# What the findings history takes out of a text besides (SECRET_VALUES in
# web/lib/scan-import/redaction.cjs), so that the report, the downloads and a ticket never hold more
# of a value than the history does: the token shapes there, in the lengths there, what follows the
# name of an authorization scheme, and what is given to a name such as password or token.
_TOKENS = re.compile(
    r"\b(?:sk-[\w-]{12,}|ghp_\w{20,}|github_pat_\w{20,}|AKIA[0-9A-Z]{16}"
    r"|AIza[0-9A-Za-z_-]{35}|xox[abprs]-[\w-]{10,})"
)
_SCHEMES = re.compile(r"\b(Bearer|Basic|Token)\s+[A-Za-z0-9._~+/=-]{8,}")
_NAMED = re.compile(
    r"\b(password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|client[_-]?secret|auth)"
    r"(\"?\s*[:=]\s*\"?)[^\s\"'&<,;]{3,}",
    re.IGNORECASE,
)
REDACTED = "[redacted]"
# Not an address with a user name in it: those are counted by _CREDENTIALS and never listed.
_HTTP = re.compile(
    r"(?<![A-Za-z0-9+.-])http://(?![^\s/@\x00]{0,300}@)"
    r"([A-Za-z0-9._\[\]:-]{3,253})(/[^\s\"'<>\\`?#\x00]{0,2048})?"
)
# Namespace names in XML and certificates: they look like addresses, and nothing is fetched from them.
_NAMESPACES = (
    "www.w3.org",
    "schemas.xmlsoap.org",
    "schemas.microsoft.com",
    "schemas.openxmlformats.org",
    "schemas.android.com",
    "ns.adobe.com",
    "purl.org",
    "xml.org",
    "relaxng.org",
)
_WEAK = re.compile(
    r"(?<![A-Za-z0-9])("
    r"MD5_(?:Init|Update|Final)|EVP_md5|CC_MD5(?:_Init)?|MD5CryptoServiceProvider|CALG_MD5"
    r"|SHA1_(?:Init|Update|Final)|EVP_sha1|CC_SHA1(?:_Init)?|SHA1CryptoServiceProvider|CALG_SHA1"
    r"|DES_(?:ecb_encrypt|set_key|ncbc_encrypt)|EVP_des_[a-z0-9_]{1,20}|CALG_3?DES"
    r"|DESCryptoServiceProvider|kCCAlgorithmDES"
    r"|RC4_set_key|EVP_rc4|CALG_RC4|kCCAlgorithmRC4"
    r")(?![A-Za-z0-9])"
)
_COMPONENTS = (
    # The version text of the library itself ends with the day of its release. A program that only names
    # a version ("needs OpenSSL 1.1.0") and a library that states one it is compatible with
    # ("OpenSSL 1.1.1 (compatible; BoringSSL)") have no date there, and embed no OpenSSL of that version.
    (
        "OpenSSL",
        re.compile(
            r"(?<![A-Za-z])OpenSSL (\d{1,2}\.\d{1,2}\.\d{1,2}[a-z]{0,2})(?![\w.])"
            r"(?=(?:-[a-z]{1,8})? {1,2}\d{1,2} [A-Z][a-z]{2} \d{4})"
        ),
    ),
    ("LibreSSL", re.compile(r"(?<![A-Za-z])LibreSSL (\d{1,2}\.\d{1,2}\.\d{1,2})(?![\w.])")),
    (
        "zlib",
        re.compile(r"(?:deflate|inflate) (\d{1,2}\.\d{1,2}(?:\.\d{1,2}){0,2}) Copyright"),
    ),
    ("libcurl", re.compile(r"(?<![A-Za-z])libcurl/(\d{1,2}\.\d{1,3}\.\d{1,2})(?![\w.])")),
    ("SQLite", re.compile(r"(?<![A-Za-z])SQLite(?: version)? (3\.\d{1,2}\.\d{1,2})(?![\w.])")),
    ("libpng", re.compile(r"(?<![A-Za-z])libpng version (\d{1,2}\.\d{1,2}\.\d{1,2})(?![\w.])")),
    ("BusyBox", re.compile(r"(?<![A-Za-z])BusyBox v(\d{1,2}\.\d{1,2}\.\d{1,2})(?![\w.])")),
    ("mbed TLS", re.compile(r"(?<![A-Za-z])[Mm]bed TLS (\d{1,2}\.\d{1,2}\.\d{1,2})(?![\w.])")),
    ("Go runtime", re.compile(r"(?<![A-Za-z0-9])go(1\.\d{1,2}(?:\.\d{1,2})?)(?![\w.])")),
)


def _shown(text: str) -> str:
    bare = _UNSEEN.sub("", text)
    safe = _SCHEMES.sub(r"\1 [redacted]", _TOKENS.sub(REDACTED, redacted(bare)))
    safe = _NAMED.sub(rf"\1\2{REDACTED}", safe)
    safe = _CREDENTIALS.sub(r"\1://[redacted]@\2", safe)
    if (
        safe == bare[: limits.MAX_DETAIL]
    ):  # nothing was redacted, so show where the unseen characters were
        safe = _UNSEEN.sub("_", text)
    return safe


def clean(value: object, limit: int | None = None) -> str:
    """Text from the binary, made safe to show: no control or direction characters, no secret, cut to
    limit and never to more than MAX_DETAIL, which is as far as the secret patterns are applied. The
    text is cleaned until that changes nothing: a cut, the mark left for a character that was taken
    out, or a value that was redacted inside another one, can complete a match the round before did
    not see. Each such round takes a match out of a text that is cut already, so they end; a text that
    is still changing after one round for each of its characters is not shown at all."""
    cut = min(limits.MAX_DETAIL, limits.MAX_DETAIL if limit is None else limit)
    text = str(value if value is not None else "")[: limits.MAX_TEXT_READ]
    safe = _shown(text)[:cut]
    for _round in range(len(safe)):
        if safe == text:
            break
        text, safe = safe, _shown(safe)[:cut]
    return safe if safe == text else REDACTED[:cut]


class Text:
    """The strings of one binary as one text, with the place in the file of every position in it."""

    __slots__ = ("text", "truncated", "_starts", "_places")

    def __init__(self, parts: list[tuple[int, int, str]], truncated: bool) -> None:
        self.truncated = truncated
        self._starts: list[int] = []
        self._places: list[tuple[int, int]] = []
        position = 0
        for offset, step, text in parts:
            self._starts.append(position)
            self._places.append((offset, step))
            position += len(text) + len(_SEPARATOR)
        self.text = _SEPARATOR.join(text for _offset, _step, text in parts)

    def offset(self, position: int) -> int:
        """The offset in the file of the character at position."""
        index = bisect_right(self._starts, position) - 1
        if index < 0:
            return 0
        offset, step = self._places[index]
        return offset + (position - self._starts[index]) * step


@lru_cache(maxsize=4)
def _runs(shortest: int, longest: int) -> tuple[re.Pattern, re.Pattern]:
    span = b"{%d,%d}" % (shortest, max(shortest, longest))
    return (
        re.compile(rb"[\t\n\r\x20-\x7e]" + span),
        re.compile(rb"(?:[\t\n\r\x20-\x7e]\x00)" + span),
    )


def extract(data: bytes) -> Text:
    """The ASCII and UTF-16LE strings of data, up to the limits on their number and total length."""
    parts: list[tuple[int, int, str]] = []
    total, truncated = 0, False
    for step, pattern in enumerate(_runs(limits.MIN_STRING, limits.MAX_STRING), start=1):
        for match in pattern.finditer(data):
            raw = match.group()
            text = raw.decode("latin-1") if step == 1 else raw[::2].decode("latin-1")
            if len(parts) >= limits.MAX_STRINGS or total + len(text) > limits.MAX_STRING_BYTES:
                truncated = True
                break
            if text.isspace():
                continue
            total += len(text)
            parts.append((match.start(), step, text))
    return Text(parts, truncated)


def _places(found: Text, positions: list[int]) -> list[int]:
    return [found.offset(position) for position in positions[: limits.MAX_OFFSETS]]


def secrets(found: Text) -> list[tuple[str, int, list[int]]]:
    """(Guard rule id, number of matches, first offsets in the file) for each Guard secret pattern that
    matches. The values are not returned."""
    from threatlint.guard.rules import _COMPILED_RULES

    results = []
    for rule, pattern in _COMPILED_RULES:
        if not rule.id.startswith("TL-SECRET"):
            continue
        positions = [match.start() for match in pattern.finditer(found.text)]
        if positions:
            results.append((rule.id, len(positions), _places(found, positions)))
    return results


def url_credentials(found: Text) -> tuple[int, list[int]]:
    """How many addresses carry a user name and password, and where the first ones are."""
    positions = [match.start() for match in _CREDENTIALS.finditer(found.text)]
    return len(positions), _places(found, positions)


def http_endpoints(found: Text) -> tuple[int, list[str]]:
    """How many different plain http:// addresses there are, and the first of them without their query."""
    seen: dict[str, None] = {}
    read: set[str] = set()  # an address that is repeated is cleaned once
    for match in _HTTP.finditer(found.text):
        host = match.group(1).lower()
        if host.split(":")[0].rstrip(".") in _NAMESPACES:
            continue
        address = match.group()
        if address in read:
            continue
        if len(read) >= limits.MAX_ADDRESSES_READ:
            break
        read.add(address)
        seen.setdefault(clean(address, limits.MAX_ENDPOINT))
        if len(seen) > 10 * limits.MAX_HTTP_ENDPOINTS:
            break
    return len(seen), list(seen)[: limits.MAX_HTTP_ENDPOINTS]


def weak_cryptography(found: Text) -> list[str]:
    """The names of MD5, SHA-1, DES and RC4 functions and constants in the strings."""
    return sorted({match.group(1) for match in _WEAK.finditer(found.text)})[
        : limits.MAX_EVIDENCE_NAMES
    ]


def components(found: Text) -> list[tuple[str, str, str]]:
    """(name, version, the text that states it) for each third-party component the strings name."""
    results: dict[tuple[str, str], str] = {}
    for name, pattern in _COMPONENTS:
        for match in pattern.finditer(found.text):
            if (name, match.group(1)) in results:  # a version that is repeated is cleaned once
                continue
            results[name, match.group(1)] = clean(match.group(), 120)
            if len(results) >= limits.MAX_COMPONENTS:
                break
    return [(name, version, evidence) for (name, version), evidence in results.items()]


def version(text: str) -> tuple[int, ...]:
    """The numbers of a version, for comparing: "1.1.1k" is (1, 1, 1)."""
    return tuple(int(part) for part in re.findall(r"\d{1,9}", text.split("-")[0])[:4])


def entropy(data: bytes) -> float:
    """The Shannon entropy of data in bits per byte: near 8 for packed or encrypted bytes."""
    if not data:
        return 0.0
    size = len(data)
    return -sum(count / size * math.log2(count / size) for count in Counter(data).values())
