"""From the facts of one binary to its findings and its hardening table.

A check judges only what the bytes state. A missing mitigation is a finding to review, not a proof that the
program can be attacked, and a signature is judged by its presence: it is never verified.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from threatlint.security_scanner.normalize import finding

from . import elf, limits, macho, pe, strings

SOURCE = "threatlint-binary"
PASS, FAIL, NOT_APPLICABLE, UNKNOWN = "pass", "fail", "not_applicable", "unknown"
# How sure a finding is, in the words a report states it with: a fact read from a header or a table of
# the file, or a conclusion from its strings or from symbols that are absent.
CONFIRMED, PLAUSIBLE = "CONFIRMED", "PLAUSIBLE"
_PROTECTION = "CWE-693"


@dataclass(frozen=True, slots=True)
class Rule:
    id: str
    title: str
    severity: str
    cwe: str
    impact: str
    recommendation: str
    check: str = (
        ""  # the name of its row in the hardening table; "" when it is not a hardening check
    )
    category: str = "binary"
    references: tuple[str, ...] = ()
    confidence: str = CONFIRMED


def _rules(*rules: Rule) -> dict[str, Rule]:
    return {rule.id: rule for rule in rules}


RULES = _rules(
    Rule(
        "TL-BIN-ELF-NX",
        "The stack can be executed",
        "HIGH",
        _PROTECTION,
        "Code that an attacker writes to the stack can run, which turns a memory error into code execution.",
        "Link without an executable stack (-z noexecstack) and mark assembly files with a .note.GNU-stack section.",
        "Non-executable stack",
    ),
    Rule(
        "TL-BIN-ELF-PIE",
        "The program is not position independent",
        "MEDIUM",
        _PROTECTION,
        "The program loads at a fixed address, so address space layout randomisation does not protect its code.",
        "Compile with -fPIE and link with -pie.",
        "Position-independent executable",
    ),
    Rule(
        "TL-BIN-ELF-RELRO",
        "Relocations are not read-only",
        "MEDIUM",
        _PROTECTION,
        "The table of function addresses stays writable, so a memory error can redirect a call.",
        "Link with -z relro -z now.",
        "Read-only relocations (RELRO)",
    ),
    Rule(
        "TL-BIN-ELF-CANARY",
        "No stack protector",
        "MEDIUM",
        _PROTECTION,
        "A stack buffer overflow can overwrite a return address without being noticed.",
        "Compile with -fstack-protector-strong.",
        "Stack protector",
        confidence=PLAUSIBLE,
    ),
    Rule(
        "TL-BIN-ELF-FORTIFY",
        "C library calls are not fortified",
        "LOW",
        _PROTECTION,
        "Copy and format calls are not checked against the size of their buffer at run time.",
        "Compile with optimisation and -D_FORTIFY_SOURCE=2 or 3.",
        "Fortified C library calls",
        confidence=PLAUSIBLE,
    ),
    Rule(
        "TL-BIN-ELF-WX",
        "A segment is writable and executable",
        "HIGH",
        "CWE-732",
        "Memory that is both writable and executable lets an attacker write code and run it.",
        "Link so that no segment is both writable and executable; review linker scripts and -z flags.",
        "No writable and executable segment",
    ),
    Rule(
        "TL-BIN-ELF-TEXTREL",
        "The code needs text relocations",
        "MEDIUM",
        _PROTECTION,
        "The loader must make the code writable to relocate it, which weakens the write protection of code.",
        "Compile every object with -fPIC and link with -z text.",
        "No text relocations",
    ),
    Rule(
        "TL-BIN-ELF-RPATH",
        "The library search path can be written by others",
        "MEDIUM",
        "CWE-426",
        "The program looks for libraries in a folder that is relative, empty or world-writable, so "
        "another user can make it load their library.",
        "Remove the run path, or use absolute system folders or $ORIGIN only.",
        "Safe library search path",
    ),
    Rule(
        "TL-BIN-ELF-SYMBOLS",
        "The binary is not stripped",
        "INFO",
        "CWE-1295",
        "Symbol names or debug sections are present. They help a reader understand the program.",
        "Strip release binaries and keep the debug symbols apart, if that is your policy.",
    ),
    Rule(
        "TL-BIN-PE-ASLR",
        "Address space layout randomisation is off",
        "MEDIUM",
        _PROTECTION,
        "The image loads at a fixed address, which makes memory errors easier to use.",
        "Link with /DYNAMICBASE and keep the relocation table.",
        "ASLR (DYNAMIC_BASE)",
    ),
    Rule(
        "TL-BIN-PE-HIGH-ENTROPY-VA",
        "High-entropy address randomisation is off",
        "LOW",
        _PROTECTION,
        "The 64-bit image uses less randomness for its addresses than Windows offers.",
        "Link with /HIGHENTROPYVA.",
        "High-entropy ASLR",
    ),
    Rule(
        "TL-BIN-PE-DEP",
        "Data execution prevention is off",
        "MEDIUM",
        _PROTECTION,
        "Data pages can be executed, which turns a memory error into code execution.",
        "Link with /NXCOMPAT.",
        "DEP (NX_COMPAT)",
    ),
    Rule(
        "TL-BIN-PE-CFG",
        "Control Flow Guard is off",
        "LOW",
        _PROTECTION,
        "Indirect calls are not checked, so a corrupted function pointer is not stopped.",
        "Compile and link with /guard:cf.",
        "Control Flow Guard",
    ),
    Rule(
        "TL-BIN-PE-SAFESEH",
        "No safe exception handler table",
        "MEDIUM",
        _PROTECTION,
        "A corrupted exception handler record on the stack can redirect execution in this 32-bit image.",
        "Link with /SAFESEH.",
        "SafeSEH",
    ),
    Rule(
        "TL-BIN-PE-GS",
        "No stack cookie",
        "MEDIUM",
        _PROTECTION,
        "A stack buffer overflow can overwrite a return address without being noticed.",
        "Compile with /GS.",
        "Stack cookie (/GS)",
    ),
    Rule(
        "TL-BIN-PE-SIGNATURE",
        "The file has no Authenticode signature",
        "LOW",
        "CWE-347",
        "Nobody can tell who published the file or whether it was changed. "
        "This check is for presence only, the signature is not verified.",
        "Sign release binaries and verify the signature where they are installed.",
        "Authenticode signature",
    ),
    Rule(
        "TL-BIN-PE-WX",
        "A section is writable and executable",
        "HIGH",
        "CWE-732",
        "Memory that is both writable and executable lets an attacker write code and run it.",
        "Give no section both write and execute access; review /SECTION options and packers.",
        "No writable and executable section",
    ),
    Rule(
        "TL-BIN-PE-PDB-PATH",
        "A debug file path is embedded",
        "INFO",
        "CWE-200",
        "The path of the debug file shows folders of the build machine and can name the account of the "
        "developer who built the file. The evidence quotes the path as it is.",
        "Link with /PDBALTPATH:%_PDB% to keep only the file name.",
    ),
    Rule(
        "TL-BIN-PE-DOTNET",
        "The file is a .NET assembly",
        "INFO",
        "",
        "Most of its code is managed, so native mitigations are judged only where they apply. "
        "Managed code can be decompiled to readable source.",
        "Review the assembly with a .NET analyser as well.",
    ),
    Rule(
        "TL-BIN-MACHO-PIE",
        "The program is not position independent",
        "MEDIUM",
        _PROTECTION,
        "The program loads at a fixed address, so address space layout randomisation does not protect its code.",
        "Link without -no_pie; position-independent executables are the default.",
        "Position-independent executable",
    ),
    Rule(
        "TL-BIN-MACHO-STACK-EXEC",
        "The stack can be executed",
        "HIGH",
        _PROTECTION,
        "Code that an attacker writes to the stack can run, which turns a memory error into code execution.",
        "Link without -allow_stack_execute.",
        "Non-executable stack",
    ),
    Rule(
        "TL-BIN-MACHO-CANARY",
        "No stack protector",
        "MEDIUM",
        _PROTECTION,
        "A stack buffer overflow can overwrite a return address without being noticed.",
        "Compile with -fstack-protector-strong.",
        "Stack protector",
        confidence=PLAUSIBLE,
    ),
    Rule(
        "TL-BIN-MACHO-SIGNATURE",
        "The file has no code signature",
        "LOW",
        "CWE-347",
        "Nobody can tell who published the file or whether it was changed. "
        "This check is for presence only, the signature is not verified.",
        "Sign release binaries and verify the signature where they are installed.",
        "Code signature",
    ),
    Rule(
        "TL-BIN-MACHO-RPATH",
        "The library search path is not a fixed place",
        "MEDIUM",
        "CWE-426",
        "The program looks for libraries in a folder that is not next to it and not a system folder, "
        "so another user may be able to make it load their library. A run path of the build machine "
        "can name the account of the developer who built the file. The evidence quotes it as it is.",
        "Use @executable_path, @loader_path or an absolute system folder only.",
        "Safe library search path",
    ),
    Rule(
        "TL-BIN-MACHO-PAGEZERO",
        "The __PAGEZERO segment is missing",
        "INFO",
        _PROTECTION,
        "Without it the lowest addresses can be mapped, which makes a NULL pointer error easier to use.",
        "Link without -pagezero_size 0.",
        "__PAGEZERO segment",
    ),
    Rule(
        "TL-BIN-IMPORT-GETS",
        "The program imports gets",
        "HIGH",
        "CWE-242",
        "gets cannot limit what it reads, so any input longer than the buffer overflows it.",
        "Replace gets with fgets or getline.",
    ),
    Rule(
        "TL-BIN-IMPORT-UNBOUNDED-COPY",
        "The program imports copy and format functions without a length",
        "MEDIUM",
        "CWE-120",
        "These functions write as much as their input holds. Where the input is not bounded by the "
        "caller, the buffer overflows.",
        "Use the bounded forms (snprintf, strlcpy, a field width for scanf) and check every length.",
    ),
    Rule(
        "TL-BIN-IMPORT-COMMAND",
        "The program starts other programs",
        "LOW",
        "CWE-78",
        "A command built from input that an attacker controls runs what the attacker chooses.",
        "Review how the argument is built. Pass an argument list, not a command line, and no input from outside.",
    ),
    Rule(
        "TL-BIN-WEAK-CRYPTO",
        "The program names weak cryptography",
        "LOW",
        "CWE-327",
        "MD5, SHA-1, DES and RC4 are broken or too weak for signatures, passwords and encryption.",
        "Review what each one protects and move to SHA-256 or better and to AES-GCM or ChaCha20-Poly1305.",
        confidence=PLAUSIBLE,
    ),
    Rule(
        "TL-BIN-URL-CREDENTIALS",
        "An address with a user name and password is embedded",
        "HIGH",
        "CWE-798",
        "Whoever has the file has the password.",
        "Take the credentials out of the build, change the password, and read it from a secret store at run time.",
        category="secrets",
        confidence=PLAUSIBLE,
    ),
    Rule(
        "TL-BIN-HTTP-ENDPOINT",
        "Plain http:// addresses are embedded",
        "INFO",
        "CWE-319",
        "What is sent to these addresses is not encrypted and can be read or changed on the way.",
        "Review each address and use https:// where the program really contacts it.",
        confidence=PLAUSIBLE,
    ),
    Rule(
        "TL-BIN-PACKED",
        "The file looks packed or encrypted",
        "LOW",
        "",
        "The code is unpacked only when the program runs, so static results are incomplete.",
        "Analyse the unpacked program, and confirm that the packer is expected for this file.",
        confidence=PLAUSIBLE,
    ),
    Rule(
        "TL-BIN-EOL-OPENSSL",
        "An OpenSSL version before 3.0 is embedded",
        "MEDIUM",
        "CWE-1104",
        "OpenSSL before 3.0 no longer gets public security fixes.",
        "Build with a supported OpenSSL release.",
        confidence=PLAUSIBLE,
    ),
    Rule(
        "TL-BIN-EOL-ZLIB",
        "A zlib version before 1.2.12 is embedded",
        "MEDIUM",
        "CWE-1104",
        "zlib before 1.2.12 can corrupt memory while it compresses certain input (CVE-2018-25032).",
        "Build with zlib 1.2.12 or later.",
        references=("https://nvd.nist.gov/vuln/detail/CVE-2018-25032",),
        confidence=PLAUSIBLE,
    ),
)

_SECRET_NAMES = {
    "TL-SECRET-AWS": "AWS access key ID",
    "TL-SECRET-GITHUB": "GitHub token",
    "TL-SECRET-PRIVATE-KEY": "private key",
    "TL-SECRET-GENERIC": "credential-like value",
}
_GETS = frozenset({"gets"})
_COPY = frozenset(
    "strcpy strcat stpcpy sprintf vsprintf scanf sscanf fscanf vscanf vsscanf vfscanf wcscpy wcscat "
    "lstrcpy lstrcat wsprintf wvsprintf".split()
)
_COMMAND = frozenset(
    "system wsystem popen wpopen execl execlp execle execv execvp execvpe execve WinExec "
    "ShellExecute ShellExecuteEx".split()
)
_FORTIFIABLE = _GETS | frozenset(
    "strcpy strcat stpcpy sprintf vsprintf memcpy memmove memset strncpy strncat snprintf vsnprintf "
    "read fgets".split()
)
_WORLD_WRITABLE = ("/tmp", "/var/tmp", "/dev/shm")
_SYSTEM_FOLDERS = ("/usr/lib", "/usr/local/lib", "/System/", "/Library/", "/Applications/")
_EOL = (
    ("OpenSSL", (3,), "TL-BIN-EOL-OPENSSL", "3.0"),
    ("zlib", (1, 2, 12), "TL-BIN-EOL-ZLIB", "1.2.12"),
)


@dataclass(slots=True)
class Verdict:
    rule: str
    state: str
    detail: str
    severity: str = ""
    title: str = ""
    impact: str = ""
    package: dict | None = None


@dataclass(slots=True)
class Assessment:
    hardening: list[dict] = field(default_factory=list)
    findings: list[dict] = field(default_factory=list)
    components: list[dict] = field(default_factory=list)
    limitations: list[str] = field(default_factory=list)


def confidence(identifier: str) -> str:
    """How sure a finding of the rule is: CONFIRMED for a fact read from a header or a table of the
    file, PLAUSIBLE for a conclusion from its strings or from symbols that are absent, and for a rule
    that is not one of ours."""
    rule = RULES.get(identifier)
    return rule.confidence if rule else PLAUSIBLE


def inside(path: str, name: str) -> str:
    """Where path is inside the file that is shown as name: "" for the file itself, the member or
    slice path for a part of it."""
    if path == name:
        return ""
    return path[len(name) + 1 :] if path.startswith(f"{name}!") else path


def report(*, name: str, path: str, **fields) -> dict:
    """One finding at path, in the file that is shown as name. Its id and its fingerprint are made
    from the rule, the place inside the file ("" for the file itself, the member or slice path for a
    part of it) and the name of the component, never from the name the file was given: the same bytes
    under another name are the same findings. path, with that name, is what is shown."""
    item = finding(source=SOURCE, path=inside(path, name), line=1, **fields)
    item["path"] = item["evidence"][0]["path"] = path
    return item


def assess(facts: dict, data: bytes, path: str, name: str) -> Assessment:
    """Everything the checks say about one binary whose facts were read from data. path is where the
    findings point: name, the sanitised file name, or name!member for a part of it."""
    result = Assessment(limitations=[strings.clean(note) for note in facts["limitations"]])
    found = strings.extract(data)
    if found.truncated:
        result.limitations.append(
            f"{path} holds more strings than the limit; the rest was not searched."
        )
    verdicts = _FORMATS[facts["format"]](facts)
    verdicts += _imports(facts)
    verdicts += _strings(found)
    verdicts += _packed(facts, data, path, result)
    verdicts += _components(found, path, result)
    for verdict in verdicts:
        rule = RULES.get(verdict.rule) or _secret_rule(verdict.rule)
        detail = strings.clean(verdict.detail)
        if rule.check:
            result.hardening.append(
                {
                    "id": rule.id,
                    "check": rule.check,
                    "state": verdict.state,
                    "detail": detail,
                    "path": path,
                }
            )
        if verdict.state == FAIL:
            result.findings.append(
                report(
                    name=name,
                    path=path,
                    category=rule.category,
                    rule=rule.id,
                    title=verdict.title or rule.title,
                    severity=verdict.severity or rule.severity,
                    snippet=detail,
                    impact=verdict.impact or rule.impact,
                    recommendation=rule.recommendation,
                    cwe=[rule.cwe] if rule.cwe else [],
                    references=list(rule.references),
                    package=verdict.package,
                    confidence="PATTERN_MATCH",
                )
            )
    return result


def _secret_rule(identifier: str) -> Rule:
    """The rule for one Guard secret pattern: TL-SECRET-AWS is reported as TL-BIN-SECRET-AWS."""
    guard = identifier.replace("TL-BIN-", "TL-", 1)
    return Rule(
        identifier,
        # Not "secret: name": a word after such a label is what every redaction takes for its value.
        f"Embedded {_SECRET_NAMES.get(guard, 'secret')}",
        "HIGH",
        "CWE-798",
        "Whoever has the file has the secret.",
        "Take the secret out of the build, revoke or rotate it, and read it from a secret store at run time.",
        category="secrets",
        confidence=PLAUSIBLE,
    )


def _each(rules: tuple[str, ...], state: str, detail: str) -> list[Verdict]:
    return [Verdict(rule, state, detail) for rule in rules]


def _listed(names: list[str]) -> str:
    return ", ".join(names[: limits.MAX_EVIDENCE_NAMES])


# --------------------------------------------------------------------------------------------- ELF


def _elf(facts: dict) -> list[Verdict]:
    hardening = tuple(
        rule for rule in RULES if rule.startswith("TL-BIN-ELF-") and RULES[rule].check
    )
    if facts["kind"] not in ("executable", "shared-library"):
        return _each(hardening, NOT_APPLICABLE, f"Not judged for a file of kind {facts['kind']}.")
    unsure = bool(facts["limitations"])
    segments, dynamic, names = facts["segments"], facts["dynamic"], facts["names"]
    verdicts = []

    stack = [segment for segment in segments if segment["type"] == elf.PT_GNU_STACK]
    if stack and stack[0]["flags"] & elf.PF_X:
        verdicts.append(
            Verdict("TL-BIN-ELF-NX", FAIL, "PT_GNU_STACK asks for an executable stack.")
        )
    elif stack:
        verdicts.append(Verdict("TL-BIN-ELF-NX", PASS, "PT_GNU_STACK is not executable."))
    elif unsure:
        verdicts.append(
            Verdict("TL-BIN-ELF-NX", UNKNOWN, "The program headers were not read in full.")
        )
    else:
        verdicts.append(
            Verdict(
                "TL-BIN-ELF-NX",
                FAIL,
                "PT_GNU_STACK is missing, so the loader decides; older systems make the stack executable.",
                "MEDIUM",
                "The stack is not marked non-executable",
            )
        )

    if facts["type"] == 2:
        verdicts.append(Verdict("TL-BIN-ELF-PIE", FAIL, "The file type is ET_EXEC."))
    elif facts["kind"] == "executable":
        verdicts.append(Verdict("TL-BIN-ELF-PIE", PASS, "The file type is ET_DYN."))
    else:
        verdicts.append(
            Verdict("TL-BIN-ELF-PIE", NOT_APPLICABLE, "A shared library is position independent.")
        )

    wx = [
        segment
        for segment in segments
        if segment["type"] == elf.PT_LOAD
        and segment["flags"] & elf.PF_W
        and segment["flags"] & elf.PF_X
    ]
    verdicts.append(
        Verdict(
            "TL-BIN-ELF-WX", FAIL, f"{len(wx)} loadable segment(s) are writable and executable."
        )
        if wx
        else Verdict("TL-BIN-ELF-WX", PASS, "No loadable segment is writable and executable.")
    )

    if dynamic is None:
        state = UNKNOWN if unsure else NOT_APPLICABLE
        verdicts += _each(
            ("TL-BIN-ELF-RELRO", "TL-BIN-ELF-TEXTREL", "TL-BIN-ELF-RPATH"),
            state,
            "The file has no dynamic section.",
        )
    else:
        relro = any(segment["type"] == elf.PT_GNU_RELRO for segment in segments)
        if relro and dynamic["bind_now"]:
            verdicts.append(
                Verdict("TL-BIN-ELF-RELRO", PASS, "Full RELRO: PT_GNU_RELRO and BIND_NOW.")
            )
        elif relro:
            verdicts.append(
                Verdict(
                    "TL-BIN-ELF-RELRO",
                    FAIL,
                    "Partial RELRO: PT_GNU_RELRO without BIND_NOW, so the function table stays writable.",
                    "LOW",
                    "Relocations are only partly read-only",
                )
            )
        else:
            verdicts.append(Verdict("TL-BIN-ELF-RELRO", FAIL, "No RELRO: PT_GNU_RELRO is missing."))
        verdicts.append(
            Verdict("TL-BIN-ELF-TEXTREL", FAIL, "The dynamic section states TEXTREL.")
            if dynamic["textrel"]
            else Verdict("TL-BIN-ELF-TEXTREL", PASS, "No TEXTREL entry.")
        )
        verdicts.append(_run_path(facts))

    libc = any(library.startswith(("libc.", "libc-")) for library in facts["libraries"])
    guards = {"__stack_chk_fail", "__stack_chk_guard", "__stack_chk_fail_local"}
    # A file that loads its libraries imports the check when its own code calls it. A statically linked
    # file holds the whole C library, the check included, whether its own code calls it or not.
    if guards & set(facts["imports"]) or (facts["libraries"] and names & guards):
        verdicts.append(Verdict("TL-BIN-ELF-CANARY", PASS, "The stack check symbols are present."))
    elif names & guards:
        verdicts.append(
            Verdict(
                "TL-BIN-ELF-CANARY",
                UNKNOWN,
                "A stack check symbol is present, but the file is statically linked, so it may be "
                "the C library's own.",
            )
        )
    elif libc and not unsure:
        verdicts.append(
            Verdict(
                "TL-BIN-ELF-CANARY",
                FAIL,
                "The file uses the C library and has no __stack_chk_fail.",
            )
        )
    else:
        verdicts.append(
            Verdict(
                "TL-BIN-ELF-CANARY",
                UNKNOWN,
                "No stack check symbol was found, and the file does not import the C library "
                "or its symbols could not be read.",
            )
        )

    imports = {_plain(name) for name in facts["imports"]}
    checked = sorted(
        name for name in facts["imports"] if name.endswith("_chk") and "stack" not in name
    )
    plain = sorted(imports & _FORTIFIABLE)
    if checked:
        verdicts.append(
            Verdict("TL-BIN-ELF-FORTIFY", PASS, f"Fortified calls: {_listed(checked)}.")
        )
    elif plain:
        verdicts.append(
            Verdict(
                "TL-BIN-ELF-FORTIFY", FAIL, f"Calls without a fortified form: {_listed(plain)}."
            )
        )
    else:
        verdicts.append(
            Verdict(
                "TL-BIN-ELF-FORTIFY", NOT_APPLICABLE, "No call that can be fortified is imported."
            )
        )

    if facts["symbols"] or facts["debug"]:
        present = " and ".join(
            label
            for label, there in (
                ("a symbol table", facts["symbols"]),
                ("debug sections", facts["debug"]),
            )
            if there
        )
        verdicts.append(Verdict("TL-BIN-ELF-SYMBOLS", FAIL, f"The file holds {present}."))
    return verdicts


def _run_path(facts: dict) -> Verdict:
    unsafe = []
    for folder in (part for path in facts["rpath"] + facts["runpath"] for part in path.split(":")):
        fixed = folder.startswith("/") and not any(
            folder == place or folder.startswith(place + "/") for place in _WORLD_WRITABLE
        )
        if not (fixed or folder.startswith(("$ORIGIN", "${ORIGIN}"))):
            unsafe.append(folder or '""')
    if unsafe:
        return Verdict("TL-BIN-ELF-RPATH", FAIL, f"Unsafe run path entries: {_listed(unsafe)}.")
    if facts["rpath"] or facts["runpath"]:
        return Verdict("TL-BIN-ELF-RPATH", PASS, "Every run path entry is absolute or $ORIGIN.")
    return Verdict("TL-BIN-ELF-RPATH", PASS, "The file sets no run path.")


# ---------------------------------------------------------------------------------------------- PE


def _pe(facts: dict) -> list[Verdict]:
    flags, config = facts["dll_characteristics"], facts["load_config"]
    dotnet, wide = facts["dotnet"], facts["bits"] == 64
    managed = "Not judged for a .NET assembly."
    unread = "The load configuration could not be read."
    # /GS, Control Flow Guard and SafeSEH are what the Microsoft compiler and linker add. Go, Rust for the
    # GNU target and MinGW write none of them, so their absence there is no missing protection.
    other = (
        ""
        if facts["msvc"]
        else "The image shows no sign of the Microsoft toolchain (no Rich header, no Visual C++ "
        "runtime), and other compilers do not write this protection."
    )
    verdicts = []

    def flag(rule: str, bit: int, name: str) -> Verdict:
        if flags & bit:
            return Verdict(rule, PASS, f"{name} is set.")
        return Verdict(rule, FAIL, f"{name} is not set.")

    if flags & pe.DYNAMIC_BASE and facts["characteristics"] & pe.RELOCS_STRIPPED:
        verdicts.append(
            Verdict(
                "TL-BIN-PE-ASLR",
                FAIL,
                "DYNAMIC_BASE is set, but the relocations are stripped, so the image cannot move.",
            )
        )
    else:
        verdicts.append(flag("TL-BIN-PE-ASLR", pe.DYNAMIC_BASE, "DYNAMIC_BASE"))
    if not wide:
        verdicts.append(
            Verdict("TL-BIN-PE-HIGH-ENTROPY-VA", NOT_APPLICABLE, "Only for 64-bit images.")
        )
    elif dotnet:
        verdicts.append(Verdict("TL-BIN-PE-HIGH-ENTROPY-VA", NOT_APPLICABLE, managed))
    else:
        verdicts.append(flag("TL-BIN-PE-HIGH-ENTROPY-VA", pe.HIGH_ENTROPY_VA, "HIGH_ENTROPY_VA"))
    verdicts.append(flag("TL-BIN-PE-DEP", pe.NX_COMPAT, "NX_COMPAT"))

    native = ("TL-BIN-PE-CFG", "TL-BIN-PE-SAFESEH", "TL-BIN-PE-GS")
    if dotnet:
        verdicts += _each(native, NOT_APPLICABLE, managed)
    elif not facts["regions"] and not facts["limitations"]:
        verdicts += _each(native, NOT_APPLICABLE, "The image has no executable section.")
    else:
        if other and not flags & pe.GUARD_CF:
            verdicts.append(Verdict("TL-BIN-PE-CFG", UNKNOWN, other))
        else:
            verdicts.append(flag("TL-BIN-PE-CFG", pe.GUARD_CF, "GUARD_CF"))
        if wide or facts["architecture"] != "x86":
            verdicts.append(
                Verdict("TL-BIN-PE-SAFESEH", NOT_APPLICABLE, "Only for 32-bit x86 images.")
            )
        elif flags & pe.NO_SEH:
            verdicts.append(
                Verdict(
                    "TL-BIN-PE-SAFESEH", NOT_APPLICABLE, "NO_SEH is set: the image has no handlers."
                )
            )
        elif config and config["handlers"]:
            verdicts.append(
                Verdict("TL-BIN-PE-SAFESEH", PASS, "A safe exception handler table is present.")
            )
        elif facts["limitations"] or other:
            verdicts.append(
                Verdict("TL-BIN-PE-SAFESEH", UNKNOWN, unread if facts["limitations"] else other)
            )
        else:
            verdicts.append(
                Verdict(
                    "TL-BIN-PE-SAFESEH",
                    FAIL,
                    "The load configuration lists no safe exception handlers.",
                )
            )
        if config and config["cookie"]:
            verdicts.append(
                Verdict("TL-BIN-PE-GS", PASS, "The load configuration names a security cookie.")
            )
        elif facts["limitations"] or other:
            verdicts.append(
                Verdict("TL-BIN-PE-GS", UNKNOWN, unread if facts["limitations"] else other)
            )
        else:
            verdicts.append(
                Verdict(
                    "TL-BIN-PE-GS",
                    FAIL,
                    "The load configuration names no security cookie."
                    if config
                    else "The image has no load configuration, so no security cookie.",
                )
            )

    verdicts.append(
        Verdict(
            "TL-BIN-PE-SIGNATURE",
            PASS,
            "A signature is present. Presence only, the signature is not verified.",
        )
        if facts["signed"]
        else Verdict(
            "TL-BIN-PE-SIGNATURE",
            FAIL,
            "The security directory is empty. Presence only, the signature is not verified.",
        )
    )
    both = pe.SECTION_WRITE | pe.SECTION_EXECUTE
    wx = [section["name"] for section in facts["sections"] if section["flags"] & both == both]
    verdicts.append(
        Verdict("TL-BIN-PE-WX", FAIL, f"Writable and executable sections: {_listed(wx)}.")
        if wx
        else Verdict("TL-BIN-PE-WX", PASS, "No section is writable and executable.")
    )
    if facts["pdb"]:
        verdicts.append(Verdict("TL-BIN-PE-PDB-PATH", FAIL, facts["pdb"]))
    if dotnet:
        verdicts.append(Verdict("TL-BIN-PE-DOTNET", FAIL, "The image has a CLR header."))
    return verdicts


# ------------------------------------------------------------------------------------------ Mach-O


def _macho(facts: dict) -> list[Verdict]:
    names, flags = facts["names"], facts["flags"]
    program = facts["kind"] == "executable"
    verdicts = []
    if not program:
        verdicts.append(
            Verdict(
                "TL-BIN-MACHO-PIE",
                NOT_APPLICABLE,
                f"Not judged for a file of kind {facts['kind']}.",
            )
        )
    elif flags & macho.MH_PIE:
        verdicts.append(Verdict("TL-BIN-MACHO-PIE", PASS, "MH_PIE is set."))
    else:
        verdicts.append(Verdict("TL-BIN-MACHO-PIE", FAIL, "MH_PIE is not set."))
    verdicts.append(
        Verdict("TL-BIN-MACHO-STACK-EXEC", FAIL, "MH_ALLOW_STACK_EXECUTION is set.")
        if flags & macho.MH_ALLOW_STACK_EXECUTION
        else Verdict("TL-BIN-MACHO-STACK-EXEC", PASS, "MH_ALLOW_STACK_EXECUTION is not set.")
    )
    if names & {"___stack_chk_fail", "___stack_chk_guard"}:
        verdicts.append(
            Verdict("TL-BIN-MACHO-CANARY", PASS, "The stack check symbols are present.")
        )
    elif facts["imports"] and not facts["limitations"]:
        verdicts.append(
            Verdict(
                "TL-BIN-MACHO-CANARY",
                FAIL,
                "The file imports functions and has no ___stack_chk_fail.",
            )
        )
    else:
        verdicts.append(
            Verdict(
                "TL-BIN-MACHO-CANARY",
                UNKNOWN,
                "The file imports nothing, or its symbols could not be read.",
            )
        )
    if facts["signed"]:
        verdicts.append(
            Verdict(
                "TL-BIN-MACHO-SIGNATURE",
                PASS,
                "A code signature is present. Presence only, the signature is not verified.",
            )
        )
    elif facts["limitations"]:
        verdicts.append(
            Verdict("TL-BIN-MACHO-SIGNATURE", UNKNOWN, "The load commands were not read in full.")
        )
    else:
        verdicts.append(
            Verdict(
                "TL-BIN-MACHO-SIGNATURE",
                FAIL,
                "LC_CODE_SIGNATURE is missing. Presence only, the signature is not verified.",
            )
        )
    unsafe = [
        path or '""'
        for path in facts["rpath"]
        if not path.startswith(("@executable_path", "@loader_path") + _SYSTEM_FOLDERS)
    ]
    if unsafe:
        verdicts.append(
            Verdict("TL-BIN-MACHO-RPATH", FAIL, f"Run path entries to review: {_listed(unsafe)}.")
        )
    else:
        verdicts.append(
            Verdict(
                "TL-BIN-MACHO-RPATH",
                PASS,
                "Every run path is next to the program or a system folder."
                if facts["rpath"]
                else "The file sets no run path.",
            )
        )
    if not (program and facts["bits"] == 64):
        verdicts.append(
            Verdict("TL-BIN-MACHO-PAGEZERO", NOT_APPLICABLE, "Only for 64-bit executables.")
        )
    elif any(s["name"] == "__PAGEZERO" and s["memory"] for s in facts["segments"]):
        verdicts.append(
            Verdict("TL-BIN-MACHO-PAGEZERO", PASS, "The __PAGEZERO segment is present.")
        )
    elif facts["limitations"]:
        verdicts.append(
            Verdict("TL-BIN-MACHO-PAGEZERO", UNKNOWN, "The load commands were not read in full.")
        )
    else:
        verdicts.append(
            Verdict("TL-BIN-MACHO-PAGEZERO", FAIL, "No __PAGEZERO segment with a size.")
        )
    return verdicts


_FORMATS = {"elf": _elf, "pe": _pe, "macho": _macho}

# ------------------------------------------------------------------------------------- all formats


def _plain(name: str) -> str:
    """An imported name without what compilers and loaders add: _gets, gets@GLIBC_2.2.5, __isoc99_scanf."""
    name = name.split("@", 1)[0].lstrip("_")
    for prefix in ("isoc99_", "isoc23_"):
        name = name.removeprefix(prefix)
    return name


def _family(imports: list[str], family: frozenset[str]) -> list[str]:
    found = []
    for name in imports:
        plain = _plain(name)
        if plain in family or (plain[-1:] in ("A", "W") and plain[:-1] in family):
            found.append(name)
    return sorted(set(found))


def _imports(facts: dict) -> list[Verdict]:
    verdicts = []
    for rule, family in (
        ("TL-BIN-IMPORT-GETS", _GETS),
        ("TL-BIN-IMPORT-UNBOUNDED-COPY", _COPY),
        ("TL-BIN-IMPORT-COMMAND", _COMMAND),
    ):
        found = _family(facts["imports"], family)
        if found:
            verdicts.append(Verdict(rule, FAIL, f"Imported: {_listed(found)}."))
    return verdicts


def _where(offsets: list[int]) -> str:
    return ", ".join(f"0x{offset:x}" for offset in offsets)


def _strings(found: strings.Text) -> list[Verdict]:
    verdicts = []
    for guard, count, offsets in strings.secrets(found):
        verdicts.append(
            Verdict(
                guard.replace("TL-", "TL-BIN-", 1),
                FAIL,
                "",
                impact=f"The pattern {guard} matches {count} time(s) in the strings of this file, "
                f"first at file offset {_where(offsets)}. The value is not shown. "
                "Whoever has the file has the secret.",
            )
        )
    count, offsets = strings.url_credentials(found)
    if count:
        verdicts.append(
            Verdict(
                "TL-BIN-URL-CREDENTIALS",
                FAIL,
                "",
                impact=f"{count} address(es) with a user name and password are in the strings of this "
                f"file, first at file offset {_where(offsets)}. The value is not shown. "
                "Whoever has the file has the password.",
            )
        )
    count, endpoints = strings.http_endpoints(found)
    if count:
        while len(" ".join(endpoints)) > limits.MAX_DETAIL:  # list only whole addresses
            endpoints.pop()
        verdicts.append(
            Verdict(
                "TL-BIN-HTTP-ENDPOINT",
                FAIL,
                " ".join(endpoints),
                impact=f"{count} different plain http:// address(es) are in the strings of this file; "
                f"at most {limits.MAX_HTTP_ENDPOINTS} are listed. What is sent to them is not encrypted.",
            )
        )
    weak = strings.weak_cryptography(found)
    if weak:
        verdicts.append(Verdict("TL-BIN-WEAK-CRYPTO", FAIL, f"Named in the file: {_listed(weak)}."))
    return verdicts


def _packed(facts: dict, data: bytes, path: str, result: Assessment) -> list[Verdict]:
    reasons = []
    names = [section.get("name", "") for section in facts.get("sections", [])]
    if b"UPX!" in data or any(name.startswith("UPX") for name in names):
        reasons.append("UPX markers")
    sampled: set[tuple[int, int]] = set()
    budget = limits.MAX_ENTROPY_SAMPLED
    for label, offset, size in facts["regions"][: limits.MAX_SEGMENTS]:
        if offset < 0 or offset >= len(data):
            continue
        size = min(size, limits.MAX_ENTROPY_BYTES, len(data) - offset)
        # A file can state the same bytes as many sections: each stretch is measured once.
        if size < limits.MIN_ENTROPY_BYTES or (offset, size) in sampled:
            continue
        if size > budget:
            result.limitations.append(
                f"{path} states more executable bytes than are measured for signs of packing; "
                "the rest was not measured."
            )
            break
        sampled.add((offset, size))
        budget -= size
        measured = strings.entropy(data[offset : offset + size])
        if measured > limits.PACKED_ENTROPY:
            reasons.append(f"entropy {measured:.2f} of 8 in {label}")
            break
    if not reasons:
        return []
    result.limitations.append(
        f"{path} looks packed or encrypted; static results for it are incomplete."
    )
    return [Verdict("TL-BIN-PACKED", FAIL, f"Signs of packing: {', '.join(reasons)}.")]


def _components(found: strings.Text, path: str, result: Assessment) -> list[Verdict]:
    detected = strings.components(found)
    for name, version, evidence in detected:
        result.components.append(
            {"name": name, "version": version, "path": path, "evidence": evidence}
        )
    verdicts = []
    for name, first_supported, rule, fixed in _EOL:
        old = sorted(
            (
                version
                for component, version, _evidence in detected
                if component == name and strings.version(version) < first_supported
            ),
            key=strings.version,
        )
        if old:
            verdicts.append(
                Verdict(
                    rule,
                    FAIL,
                    f"{name} {', '.join(old)}",
                    package={"name": name, "version": old[0], "fixedVersion": fixed},
                )
            )
    return verdicts
