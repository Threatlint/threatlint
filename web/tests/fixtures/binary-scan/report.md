# Binary analysis: app.apk

**File name**: `app.apk`
**SHA-256**: `2670a13a4949819dd1602d015c6535f2d3fad87a8e17551fb1065352f8722fb7`
**Size**: 1,259 bytes
**Format**: ZIP-based container, archive
**Scanned at**: 2026-01-01T00:00:00Z
**Engine**: Threatlint binary analysis 0.0.0
**Status**: Complete
**Findings**: 7 (3 High, 3 Medium, 1 Info)

## Summary

| Severity | Findings |
| --- | --- |
| Critical | 0 |
| High | 3 |
| Medium | 3 |
| Low | 0 |
| Info | 1 |
| Unknown | 0 |

## Hardening

| Check | Result | Where | Detail |
| --- | --- | --- | --- |
| Non-executable stack | Fail | `app.apk!lib/libweak.so` | `PT_GNU_STACK asks for an executable stack.` |
| Position-independent executable | Pass | `app.apk!lib/libweak.so` | `The file type is ET_DYN.` |
| No writable and executable segment | Pass | `app.apk!lib/libweak.so` | `No loadable segment is writable and executable.` |
| Read-only relocations (RELRO) | Fail | `app.apk!lib/libweak.so` | `No RELRO: PT_GNU_RELRO is missing.` |
| No text relocations | Pass | `app.apk!lib/libweak.so` | `No TEXTREL entry.` |
| Safe library search path | Pass | `app.apk!lib/libweak.so` | `The file sets no run path.` |
| Stack protector | Fail | `app.apk!lib/libweak.so` | `The file uses the C library and has no __stack_chk_fail.` |
| Fortified C library calls | Pass | `app.apk!lib/libweak.so` | `Fortified calls: __memcpy_chk.` |

## Findings

## [BIN-001] — Embedded AWS access key ID

**Severity**: High
**Confidence**: Plausible
**Location**: `app.apk!lib/libweak.so`
**Rule**: `TL-BIN-SECRET-AWS`
**CWE**: CWE-798
**Fingerprint**: `e4cda73b0a41591222a2cdf0795f230a7518c3b2eec539ef13770f2f31423685`
**Impact**: The pattern TL-SECRET-AWS matches 1 time(s) in the strings of this file, first at file offset 0x21c. The value is not shown. Whoever has the file has the secret.

### Evidence

- Location: `app.apk!lib/libweak.so`

~~~~text
[secret redacted]
~~~~

**Remediation**: Take the secret out of the build, revoke or rotate it, and read it from a secret store at run time.

## [BIN-002] — The stack can be executed

**Severity**: High
**Confidence**: Confirmed
**Location**: `app.apk!lib/libweak.so`
**Rule**: `TL-BIN-ELF-NX`
**CWE**: CWE-693
**Fingerprint**: `f07fb9cbd91fe2987f1c83a1946c9af8b2e49895b5aac025c9bc62b8b2e6ee63`
**Impact**: Code that an attacker writes to the stack can run, which turns a memory error into code execution.

### Evidence

- Location: `app.apk!lib/libweak.so`

~~~~text
PT_GNU_STACK asks for an executable stack.
~~~~

**Remediation**: Link without an executable stack (-z noexecstack) and mark assembly files with a .note.GNU-stack section.

## [BIN-003] — An address with a user name and password is embedded

**Severity**: High
**Confidence**: Plausible
**Location**: `app.apk!lib/libweak.so`
**Rule**: `TL-BIN-URL-CREDENTIALS`
**CWE**: CWE-798
**Fingerprint**: `fd84ef6fa6dffac964ac314eec91cea1fde162a52d19fd0e68f53062bda986b4`
**Impact**: 1 address(es) with a user name and password are in the strings of this file, first at file offset 0x231. The value is not shown. Whoever has the file has the password.

### Evidence

- Location: `app.apk!lib/libweak.so`

~~~~text
[secret redacted]
~~~~

**Remediation**: Take the credentials out of the build, change the password, and read it from a secret store at run time.

## [BIN-004] — An OpenSSL version before 3.0 is embedded

**Severity**: Medium
**Confidence**: Plausible
**Location**: `app.apk!lib/libweak.so`
**Rule**: `TL-BIN-EOL-OPENSSL`
**CWE**: CWE-1104
**Fingerprint**: `0c68ea311a3a172e39463e40ea39ab17c62ed149f20bf053a4560190e56921f5`
**Component**: `OpenSSL 1.0.2k`
**Impact**: OpenSSL before 3.0 no longer gets public security fixes.

### Evidence

- Location: `app.apk!lib/libweak.so`

~~~~text
OpenSSL 1.0.2k
~~~~

**Remediation**: Build with a supported OpenSSL release.

## [BIN-005] — No stack protector

**Severity**: Medium
**Confidence**: Plausible
**Location**: `app.apk!lib/libweak.so`
**Rule**: `TL-BIN-ELF-CANARY`
**CWE**: CWE-693
**Fingerprint**: `628663143975f373131bd8d072bb9510ebe472bc54b4e30f7315d28e1364125c`
**Impact**: A stack buffer overflow can overwrite a return address without being noticed.

### Evidence

- Location: `app.apk!lib/libweak.so`

~~~~text
The file uses the C library and has no __stack_chk_fail.
~~~~

**Remediation**: Compile with -fstack-protector-strong.

## [BIN-006] — Relocations are not read-only

**Severity**: Medium
**Confidence**: Confirmed
**Location**: `app.apk!lib/libweak.so`
**Rule**: `TL-BIN-ELF-RELRO`
**CWE**: CWE-693
**Fingerprint**: `7d41d917ea1ea59fda7cd40aaf40e551b4b7dd8d3ad0a57ca870623c1b804d5f`
**Impact**: The table of function addresses stays writable, so a memory error can redirect a call.

### Evidence

- Location: `app.apk!lib/libweak.so`

~~~~text
No RELRO: PT_GNU_RELRO is missing.
~~~~

**Remediation**: Link with -z relro -z now.

## [BIN-007] — Plain http:// addresses are embedded

**Severity**: Info
**Confidence**: Plausible
**Location**: `app.apk!lib/libweak.so`
**Rule**: `TL-BIN-HTTP-ENDPOINT`
**CWE**: CWE-319
**Fingerprint**: `d4b6fcbc3901769b1153975a5700874e9fa5e9f552b16b051c4dbbc9ea0dd1e3`
**Impact**: 1 different plain http:// address(es) are in the strings of this file; at most 20 are listed. What is sent to them is not encrypted.

### Evidence

- Location: `app.apk!lib/libweak.so`

~~~~text
http://plain.example/a
~~~~

**Remediation**: Review each address and use https:// where the program really contacts it.

## Components

| Component | Version | Where | Evidence |
| --- | --- | --- | --- |
| `OpenSSL` | `1.0.2k` | `app.apk!lib/libweak.so` | `OpenSSL 1.0.2k` |

## Coverage and limitations

**Coverage**: Complete
**Archive members**: 1 listed, 1 analysed, 0 skipped
**Limits**: 100 MB for one binary, 200 binaries of one archive, 2000 findings

- The file was parsed and never run. A missing protection is something to review, not proof that the program can be attacked.
- A signature is judged by its presence only. It is not verified.
