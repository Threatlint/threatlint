---
title: Scan a compiled binary
description: Check an ELF, PE or Mach-O file, or a ZIP-based package, for missing hardening, risky imports, embedded secrets and end-of-life components, without its source code.
---

# Scan a compiled binary

:::info At a glance
- **What it's for:** Check a compiled program for missing hardening, risky functions, embedded secrets and end-of-life components when you have the file but not its source.
- **Who it's for:** Anyone who ships, receives or reviews a binary: a release build, a vendor delivery, a mobile package.
- **Before you start:** One file of up to 100 MB. No repository, no model and no extra scanner are needed.
- **Safe by default:** the file is only read, never run. In the Workbench it is never stored: it is held in memory while it is analysed, never written to disk, and destroyed when the scan ends: its bytes are overwritten with zeros. Only the report and the findings are kept.
:::

Binary analysis reads what the bytes of a file state: its headers, its import tables and the text inside it. It is deterministic, so the same file gives the same findings, whatever it is named. A finding is a lead to review, not proof that the program can be attacked.

## What you can scan

| Format | Examples |
| --- | --- |
| ELF | Linux and Android programs, shared libraries (`.so`), object files |
| PE | Windows programs and libraries (`.exe`, `.dll`), including .NET assemblies |
| Mach-O | macOS and iOS programs and libraries, including universal (fat) files; each slice is checked |
| ZIP-based package | `.zip`, `.jar`, `.war`, `.apk`, `.ipa`, `.nupkg`, `.whl`: every ELF, PE and Mach-O file inside is checked |

The format is read from the content, not from the file name. A file that is none of these is refused with "This file is not an ELF, PE, Mach-O or ZIP-based binary."

## Run it in the Workbench

The page is the same in the desktop app and the hosted web app.

1. Open **Review code → Scan a binary**.
2. Drop the file on the page, or choose **Choose file…**.
3. Choose **Start analysis**. **Cancel** stops it.
4. Read the **Hardening** table, then the **Findings**, highest severity first, then **Components** and the coverage notes.

When the scan ends, the binary is destroyed and the status line says so: "The binary was destroyed." A scan that finished is saved without a further step: its report goes to **Findings** and its findings are posted. The line under the status says where the report went. It names an organization only when the Workbench saved the report for one, as the desktop app does while an organization is open: "Saved to Reports and shared with \<organization>." Otherwise it says that the report is in the Report library. In the hosted web app the line says that the report is in the Report library. With an organization open that is the library of the organization, as for every other report: all its members see it, and [in both apps](web-app.md#the-reports-of-an-organization) where they share one library. Without one it is your own. See [What is saved](#what-is-saved).

One binary is analysed at a time and one more waits for its turn. A third upload is refused before any of it is read. An analysis that takes longer than five minutes is stopped.

In an organization, administrators and analysts can start a scan, retry a failed save and remove a scan from the list; viewers can read the results and the saved report. A scan belongs to the organization that was open when it started and is shown only there. Its report and findings are saved for that organization, also when you open another one before the scan ends. Nothing can be started in a suspended organization.

## Run it from the CLI

```bash
threatlint binary-scan scan --file ./build/server                 # the result as JSON
threatlint binary-scan scan --file app.apk --format sarif --output app.sarif
threatlint binary-scan scan --file server.exe --pdf server.pdf --fail-on high
```

| Option | What it does |
| --- | --- |
| `--file PATH` | The binary to analyse, up to 100 MB. It is opened read-only and never changed or deleted |
| `--stdin` | Read the binary from standard input instead of a file: the raw bytes as they are, up to 100 MB. No JSON and no base64 |
| `--name NAME` | Only with `--stdin`: the file name to show for the binary. Without it the name is `binary` |
| `--format json\|sarif` | Print the result as JSON (default) or as SARIF 2.1.0 |
| `--output OUT` | Write the JSON or SARIF to this file instead of printing it |
| `--pdf OUT` | Also write the report as a PDF. This needs only Python 3 |
| `--fail-on critical\|high\|medium\|low` | Exit with code 2 when a finding has this severity or a higher one |

| Exit code | Meaning |
| --- | --- |
| `0` | The analysis finished |
| `1` | It could not be done. Standard error holds one line, `{"error": "<plain sentence>"}` |
| `2` | A finding meets `--fail-on`. The result is still printed or written. A command line that cannot be read also ends with `2`, with the usage text on standard error |

### From standard input

Pipe the bytes of the binary into `--stdin` when they come from another program and you do not want them on disk, for example one library out of a package:

```bash
unzip -p app.apk lib/arm64-v8a/libapp.so | threatlint binary-scan scan --stdin --name libapp.so
```

Standard input is read once, up to the limit, and held in memory only. The name you give is a label: only its last path part is kept, and unusual characters become `_`. This is also how the Workbench hands an upload to the analysis.

### Export a result

`export` turns a result that `scan` printed into another format, without the binary:

```bash
threatlint binary-scan scan --file ./build/server --output result.json
jq '{result: .}' result.json | threatlint binary-scan export --format markdown | jq -r .body | base64 -d > report.md
```

| Part | What it is |
| --- | --- |
| `--format json\|sarif\|markdown\|pdf` | The format to make. Required |
| Standard input | One JSON object, `{"result": <the result>}` |
| Standard output | One line of JSON with `contentType`, `filename`, `encoding` (always `base64`) and `body` |

| Format | Content type | File name ends with |
| --- | --- | --- |
| `json` | `application/json` | `.json` |
| `sarif` | `application/sarif+json` | `.sarif` |
| `markdown` | `text/markdown` | `.md` |
| `pdf` | `application/pdf` | `.pdf` |

The Markdown is the report the Workbench saves: the file's facts, the summary, the hardening table, one card per finding headed `[BIN-001]`, `[BIN-002]` and so on in order of severity, the components and the coverage notes. Each card carries the fingerprint of its finding and its [confidence](#confidence). Text from the binary, such as a path, a component or a coverage note, is written as code, so nothing in it becomes a link or a heading.

### In CI

Scan the build output after the build step, keep the SARIF, and let the exit code stop the job:

```bash
threatlint binary-scan scan --file ./build/server \
  --format sarif --output binary-analysis.sarif --fail-on high
```

Keep `binary-analysis.sarif` as a build artifact, or hand it to any tool that reads SARIF 2.1.0. Save it in a step that also runs when the scan exits with code 2, because the file is written before the exit code is decided. Each result carries a stable fingerprint, so a later run reports the same finding under the same identity, also when the build output has another file name or folder; see [How a finding is identified](#how-a-finding-is-identified).

Start without `--fail-on`, read a few results, then choose the threshold. Many released binaries lack at least one protection.

## What it checks

Every hardening check that was evaluated is listed in the **Hardening** table with one of four results: **pass**, **fail**, **not applicable** (the check has no meaning for this file, for example SafeSEH on a 64-bit image) or **unknown** (the table it needs could not be read in full, or the file gives no sign either way). Only a failed check is also a finding: **unknown** is not a finding, so read those rows yourself.

### ELF

| Rule | What it reports | Severity |
| --- | --- | --- |
| `TL-BIN-ELF-NX` | The stack can be executed | High; Medium when the file does not say (`PT_GNU_STACK` is missing) |
| `TL-BIN-ELF-PIE` | The program is not position independent | Medium |
| `TL-BIN-ELF-RELRO` | Relocations are not read-only | Medium with no RELRO, Low with partial RELRO |
| `TL-BIN-ELF-CANARY` | No stack protector | Medium |
| `TL-BIN-ELF-FORTIFY` | C library calls are not fortified | Low |
| `TL-BIN-ELF-WX` | A segment is writable and executable | High |
| `TL-BIN-ELF-TEXTREL` | The code needs text relocations | Medium |
| `TL-BIN-ELF-RPATH` | The library search path is relative, empty or in a world-writable folder | Medium |
| `TL-BIN-ELF-SYMBOLS` | The binary is not stripped (finding only) | Info |

The stack protector is **unknown** for a statically linked file that holds a stack check symbol: the symbol may be the C library's own. It is also unknown when no such symbol was found and the file does not import the C library.

### PE

| Rule | What it reports | Severity |
| --- | --- | --- |
| `TL-BIN-PE-ASLR` | Address space layout randomisation is off (`DYNAMIC_BASE`) | Medium |
| `TL-BIN-PE-HIGH-ENTROPY-VA` | High-entropy address randomisation is off (64-bit) | Low |
| `TL-BIN-PE-DEP` | Data execution prevention is off (`NX_COMPAT`) | Medium |
| `TL-BIN-PE-CFG` | Control Flow Guard is off | Low |
| `TL-BIN-PE-SAFESEH` | No safe exception handler table (32-bit) | Medium |
| `TL-BIN-PE-GS` | No stack cookie (`/GS`) | Medium |
| `TL-BIN-PE-SIGNATURE` | No Authenticode signature. Presence only: the signature is not verified | Low |
| `TL-BIN-PE-WX` | A section is writable and executable | High |
| `TL-BIN-PE-PDB-PATH` | A debug file path is embedded (finding only). The path is quoted as evidence | Info |
| `TL-BIN-PE-DOTNET` | The file is a .NET assembly; native protections are judged only where they apply (finding only) | Info |

The stack cookie, Control Flow Guard and SafeSEH are what the Microsoft compiler and linker add. For an image with no sign of that toolchain (no Rich header and no Visual C++ runtime), such as a Go, Rust or MinGW build, their absence is **unknown**, not a failure. They are also unknown when the load configuration could not be read, and **not applicable** for an image without an executable section.

### Mach-O

| Rule | What it reports | Severity |
| --- | --- | --- |
| `TL-BIN-MACHO-PIE` | The program is not position independent | Medium |
| `TL-BIN-MACHO-STACK-EXEC` | The stack can be executed | High |
| `TL-BIN-MACHO-CANARY` | No stack protector | Medium |
| `TL-BIN-MACHO-SIGNATURE` | No code signature. Presence only: the signature is not verified | Low |
| `TL-BIN-MACHO-RPATH` | A library search path that is not `@executable_path`, `@loader_path` or a system folder | Medium |
| `TL-BIN-MACHO-PAGEZERO` | The `__PAGEZERO` segment is missing | Info |

### Every format

| Rule | What it reports | Severity |
| --- | --- | --- |
| `TL-BIN-IMPORT-GETS` | The program imports `gets` | High |
| `TL-BIN-IMPORT-UNBOUNDED-COPY` | It imports copy and format functions without a length (`strcpy`, `strcat`, `sprintf`, `scanf` and their relatives) | Medium |
| `TL-BIN-IMPORT-COMMAND` | It starts other programs (`system`, `popen`, `exec*`, `WinExec`, `ShellExecute`): review how the argument is built | Low |
| `TL-BIN-WEAK-CRYPTO` | It names MD5, SHA-1, DES or RC4 | Low |
| `TL-BIN-SECRET-AWS`, `TL-BIN-SECRET-GITHUB`, `TL-BIN-SECRET-PRIVATE-KEY`, `TL-BIN-SECRET-GENERIC` | An embedded secret: an AWS access key ID, a GitHub token, a private key, or a credential-like value | High |
| `TL-BIN-URL-CREDENTIALS` | An address with a user name and password is embedded | High |
| `TL-BIN-HTTP-ENDPOINT` | Plain `http://` addresses are embedded (at most 20 are listed) | Info |
| `TL-BIN-PACKED` | The file looks packed or encrypted, so static results are incomplete | Low |
| `TL-BIN-EOL-OPENSSL` | An OpenSSL version before 3.0 is embedded: the library's own version text, which ends with its release date | Medium |
| `TL-BIN-EOL-ZLIB` | A zlib version before 1.2.12 is embedded (CVE-2018-25032) | Medium |

There is one finding per rule and file. Repeated evidence, such as every risky import of one family, is gathered into that finding.

A secret is never shown: the evidence reads `[secret redacted]`, and the finding names the kind of secret, how many were found and where in the file they are. Treat a real one as exposed and rotate it. A secret in the file's name, or in the name of a file inside a package, is redacted too: the name of a file inside a package shows `[redacted]` in its place, the uploaded file's name `(redacted)`.

Other text is quoted as the binary has it, except what reads as a credential. A token of a known shape, the words after `Bearer`, `Basic` or `Token`, and the value given to a name such as `password`, `token`, `secret` or `api_key` are replaced by `[redacted]`. This is done by shape, so harmless text can be replaced as well: a file named `Basic Calculator.exe` is shown as `Basic (redacted)`. The report, the downloads, the findings history and a ticket are all made from the text after this step. A debug file path or a library search path can hold the name of a developer's account, and it goes into the report, the findings history and a ticket with the finding.

### How a finding is identified

Each finding has a fingerprint, and its id is the first 24 characters of that. Both are made from three things: the rule, the place inside the binary (the path of the file inside a package or the slice of a universal file; nothing for the uploaded file itself) and the name of the component, when the finding is about one.

The name of the uploaded file is not part of them. The same bytes under another file name give the same findings with the same ids, and the report still shows each finding under the name you gave. The same rule also has the same id in two different binaries: the SHA-256 of the binary tells those apart. **Times found** in the Report library does not look at the SHA-256 yet: there, two binaries with the same file name count as the same one.

### Confidence

Each finding card of a report states one of two words:

| Confidence | Meaning | Rules |
| --- | --- | --- |
| **Confirmed** | A fact read from a header or a table of the file | Every rule that is not named in the next row |
| **Plausible** | A conclusion from the text inside the file, or from symbols that are absent | `TL-BIN-ELF-CANARY`, `TL-BIN-ELF-FORTIFY`, `TL-BIN-MACHO-CANARY`, `TL-BIN-WEAK-CRYPTO`, `TL-BIN-URL-CREDENTIALS`, `TL-BIN-HTTP-ENDPOINT`, `TL-BIN-PACKED`, `TL-BIN-EOL-OPENSSL`, `TL-BIN-EOL-ZLIB` and every secret rule |

The words are in the saved report, the Markdown and the PDF. The JSON result and the SARIF keep `PATTERN_MATCH` for every finding.

### Components

The **Components** table lists every library or runtime whose version text was found: OpenSSL, LibreSSL, zlib, libcurl, SQLite, libpng, BusyBox, mbed TLS and the Go runtime. Only OpenSSL before 3.0 and zlib before 1.2.12 become findings. The table is an inventory, not a vulnerability lookup.

OpenSSL is listed only by the version text of the library itself, which ends with the day of its release, as in `OpenSSL 1.1.1w  11 Sep 2023`. A program that only names a version, or a library that states one it is compatible with, as BoringSSL and AWS-LC do, is not listed and gives no finding. zlib is recognised with two-part versions such as 1.3 as well.

## What happens to the binary

The binary is never stored.

- **In the Workbench** the file is uploaded as it is, held in memory once while it waits and is analysed, and handed to the analysis without ever being written to disk. When the scan ends, whether it finished, failed or was cancelled, Threatlint destroys it: the memory that held its bytes is overwritten with zeros and every reference to it is dropped. An upload that is refused or does not arrive whole is overwritten the same way. It is not logged, not encoded as text, and not kept with the result, the report or the findings.
- **In the hosted web app** the web server passes the upload on as it arrives and keeps no temporary file of it. The operator of a server sets this up once, and a server that is not set up refuses the upload; see [Binary uploads](web-vps-deployment.md#binary-uploads).
- **With the CLI** the file is read where it is. Nothing is uploaded, and the only files written are the ones you name with `--output` and `--pdf`.

## What is saved

Every scan that finishes, with the status **completed** or **partial**, is saved automatically. There is no button for it.

| What | Where it goes |
| --- | --- |
| The report | **Findings** and its **Report library**, as **Binary analysis: \<file name>** in the workspace **Binary analyses**, as Markdown and PDF. A report that the desktop app saves for an organization is shared with its members, who get it as they get every other report; the report of your own work stays yours. In the hosted web app a report goes to the library of the organization that is open, whose members all see it, or to your own when none is |
| The findings | The findings history that **Repository risk** and **Metrics** read, under **Binary analyses**, with the file's name and SHA-256 as the place of each finding |
| The binary | Nowhere |

The scan counts as running until both steps were tried. The line under the status then says that the report was saved and how many findings were posted, and links to the report. While the scan is running the page has no result yet, also while the report is being saved.

- Each scan saves a report of its own. A second scan of the same file is a second report.
- The findings are not posted twice. They are filed under the file's name and SHA-256, as other findings are under a branch and a revision. A second scan of a file with the same name and SHA-256 adds an observation to the findings that are already there. The same bytes under another file name are the same findings, with the same ids and fingerprints, listed under that name as well.
- If posting failed and the scan is gone from the list, the findings are not lost. The next time saved reports are brought into the findings history, they are taken from the report: the findings that have a card, without their evidence. A report whose scan posted its findings is counted as a duplicate there.
- A report holds the 500 most severe findings as cards. All findings of the result, up to 2,000, are posted.
- A secret is never saved: the report and the posted finding hold `[secret redacted]`.
- A scan that failed or was cancelled has no result, so nothing is saved.

If a step fails, the scan still ends with its result, and the page says which step failed and shows **Retry**. **Retry** appears only then. It repeats only the step that failed, and one scan has one report: a retry never saves a second one. It needs the result in the Workbench's memory: after you remove the scan, or after the Workbench stops, scan the file again instead.

The record of a scan, with its result, stays in the Workbench's memory until you choose **Remove**, 25 newer scans in the same organization push it out, or the Workbench stops. Unusually large results can push older ones out sooner. That takes only the record: the saved report and the posted findings stay. Delete a report in **Findings** when you no longer need it.

## Download the result

A finished scan offers **Download PDF**, **Download SARIF** and **Download JSON**. Each file is generated at that moment, from the result in memory, and is not stored. The downloads are available until you remove the scan or the Workbench stops. After that, open the saved report in **Findings**, which has its own Markdown and PDF.

| Format | Holds |
| --- | --- |
| PDF | A report to read and hand on: the file's name, SHA-256, size and format, the summary, the hardening table, one card per finding, the components and the coverage notes. A very large result shows the 500 most severe findings and 1,000 hardening rows and says how many more are in the other two formats |
| SARIF | SARIF 2.1.0 with every finding, its rule, severity and fingerprint; the hardening table and components are in the run's properties |
| JSON | The whole result as Threatlint produced it |

The download is named `threatlint-binary-<first 12 characters of the SHA-256>`, never after the uploaded file. One download is made at a time.

## Send findings to a defect tracker

Connect your defect tracker. We strongly recommend it: findings from every scan then land in one place, with owners, status and history, and reporting takes one click instead of a file hand-off. The saved report records what was found; a ticket gives each finding an owner.

Connect a tracker that creates tickets under **Settings → Integrations**: Jira, Azure Boards, GitHub Issues or DefectDojo. See [Manage connections and tickets](integrations.md). With none connected, the page shows **Connect a defect tracker**, which opens that page.

There are two ways to send findings, and each finding becomes its own ticket either way.

**From the scan page**, while the scan is still in the list:

1. Tick the findings to send. Critical, High and Medium are ticked for you.
2. Choose the tracker, then **Send selected findings to the tracker**, and confirm.

Each ticket has the file's name and SHA-256, the rule, severity, CWE, impact, recommendation and the evidence. Each row shows its result with a link to the ticket. If the tracker refuses access or rate-limits requests, sending stops and the rest are marked not sent. This way reaches every finding of the result.

**From the saved report**, at any later time: open the report in **Findings** and choose **Push findings…**, as for every other report. See [Push several findings](integrations.md#push-several-findings). This way reaches the findings that have a card in the report, the 500 most severe.

The two ways never open two tickets for one finding. A ticket is remembered by the file's SHA-256 and the finding, not by the scan or the report. A finding already sent to a tracker keeps its ticket whichever way you ask again, in either order, and also when you scan the same file again, under the same name or another one. This holds for the report as your Workbench saved it. A copy of the report that another member gets from the organization's library does not carry it: **Push findings…** from such a copy can open a second ticket for a finding.

Administrators and analysts can send findings; an administrator connects the tracker. ServiceNow AVR is pull-only and is not offered. While an organization is open in the desktop app, the page says that its connections cannot be used for this yet.

A ticket begins with the line `ThreatLint reference: binary-<sha256>/<finding-id>`, followed by a random code of 32 characters. Whoever has the binary can work out the reference, so only a ticket with the code of the creation is taken for its ticket. Use the line to [recover an uncertain ticket creation](integrations.md#recover-an-uncertain-ticket-creation).

## Limits

| Limit | Value |
| --- | --- |
| One binary | 100 MB (100 × 1024 × 1024 bytes) |
| Findings in one result | 2,000 |
| Binaries analysed inside one package | 200; up to 2,000 entries are listed |
| One file inside a package | 64 MiB unpacked, and 256 MiB for all of them together |
| Nested packages | Not opened: a package inside a package is counted as skipped |
| Slices of one universal Mach-O file | 16 |
| Executable bytes measured for signs of packing | 4 MiB of one section, and 16 MiB in one binary |
| Time for one package or universal file | After 120 seconds no further part is started; the rest is skipped and noted |
| Scans in the Workbench at one time | One is analysed and one waits |
| Time for one analysis in the Workbench | Five minutes, counted from its start and not from the upload |
| Time for one upload to arrive | 30 minutes |
| Finding cards in a saved report, a PDF or the Markdown | 500, the most severe; the hardening table has up to 1,000 rows |
| Scan records kept in the Workbench's memory | 25 per organization |

### What partial means

A scan ends as **completed** when every part of the file was analysed, and as **partial** when a part was left out. A partial scan is a finished scan: it has a result, its report is saved and its findings are posted. The coverage notes say what was left out and why. These are the causes:

- A limit of the table above was reached: more entries, more binaries or more unpacked bytes in a package than are read, more slices, more findings, more executable bytes than are measured for packing, or the 120 seconds.
- A package holds another package, an encrypted entry, an entry packed with a method other than stored or deflated, or an entry that claims to unpack to far more than its stored size. These are skipped.
- Entries of a package share their bytes with another entry, or together state more packed bytes than the package holds. Each such entry is skipped: "N entries share their bytes with another entry and were not read again."
- The file looks packed or encrypted (`TL-BIN-PACKED`), so its code is not visible to a static check.
- A binary inside a package, or a slice of a universal file, is damaged and was not analysed, or a table or the text inside a file could not be read in full.

Files of a package that are no ELF, PE or Mach-O file do not make a scan partial. They are listed and counted, and a package that holds them beside its binaries is **completed** when nothing else was left out. An entry that is named like a folder and holds bytes is read like any other file.

Read those notes before you call a binary clean. Whatever was left out has no findings because it was not checked.

## What it does not do

- It does not run, load, unpack or emulate the program, and it does not disassemble code.
- It gives no malware verdict.
- It does not look components up in a vulnerability database. The two end-of-life rules above are the only version findings.
- It does not verify a signature: it reports only whether one is present.
- Inside a package it checks the native binaries only. Java classes, DEX code, scripts, manifests and configuration files are counted, not searched. For an Android or iOS app's source, use [MobSF](mobsf.md); for a full MobSF report of an APK, upload it in [Finding triage](reports.md#supported-uploaded-reports).
- It does not read `tar`, `deb`, `rpm` or firmware images, and no file over 100 MB.
- It does not store the binary, so it cannot scan it again later. Keep the file yourself.
- It cannot know how a file is installed, for example with setuid rights.
- It has no MCP tool yet.

No findings means no match in the checks that ran. It is not a security certification.

## Troubleshooting

| You see | Do this |
| --- | --- |
| "This file is not an ELF, PE, Mach-O or ZIP-based binary." | The content is another format, whatever the file is named. Scripts, Java class files, `tar` archives and installers are not read. Unpack an installer and scan the program inside |
| "The binary exceeds the 100 MB limit" or "This file is larger than 100 MB, the limit for one binary." | Scan the largest programs of the delivery one by one, or strip debug symbols into a separate file first |
| A page of the web server that says the request is too large, for a file under 100 MB | The web server in front of the hosted app still has its old limit. Its operator applies [Binary uploads](web-vps-deployment.md#binary-uploads) |
| "This server is not set up for binary uploads yet. Ask its operator to install the nginx block for binary uploads." | The web server in front of the hosted app would keep the upload in a temporary file, so the upload is refused. Its operator applies [Binary uploads](web-vps-deployment.md#binary-uploads) |
| "The upload of the binary was interrupted" | The connection ended before the whole file arrived, or the upload took longer than 30 minutes. Upload it again on a faster line |
| "This file is empty." or "The file is cut short or damaged." | The upload or the build was incomplete. Compare the file's size and checksum with the original |
| "A binary is already being analysed. Wait for it to finish." | One scan runs at a time and one may wait. Try again when the running scan ends |
| "The binary analysis took too long and was stopped. No result is claimed." | The scan passed five minutes. Scan the binaries of a large package one by one |
| The status is **partial** | Open the coverage notes. A packed file, a nested package, an encrypted entry or a limit left something out |
| `TL-BIN-PACKED` | The code is unpacked only when the program runs. Scan the unpacked build if you have it |
| Almost every hardening row is **not applicable** | The file is an object file or a .NET assembly, where most native protections have no meaning |
| A scan is gone from the list | The list is kept in memory only. Its report is in **Findings**, in the workspace **Binary analyses**, and its findings are still posted |
| "The report could not be saved. Try again." or "The findings could not be added to the findings history. Try again." | Choose **Retry**. The result is not lost, and the downloads still work |
| "The saved history has no room for this report. Delete reports you no longer need, then try again." | Delete old reports in **Findings**, then choose **Retry** |
| "The findings history has no room for these findings." | The findings were not posted. Use the saved report, and send the findings to a tracker |
| "The report of this analysis could not be checked against its findings and was not saved." | Text inside the binary would have read as a finding of its own, or as a link, an image or HTML, so the report was refused. Download the PDF, SARIF or JSON instead. Posting the findings is a step of its own and does not depend on the report |
| "Stopped: you may not work in this organization any more." | Your access to the organization ended while the scan ran. Nothing more was saved there |
| "The download could not be made. Try again." | Try the download again; choose SARIF or JSON if the PDF keeps failing |
| A finding shows "Not sent" | Read the reason beside it. Check the tracker connection under **Settings → Integrations** and your role, then send the remaining findings again |
| `threatlint: command not found` | See [Install Threatlint](setup.md) |

**Next:** scan the source too with the [security scanner](security-scanner.md), or connect a tracker in [Manage connections and tickets](integrations.md).
