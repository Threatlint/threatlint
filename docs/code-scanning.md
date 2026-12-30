---
title: Scan code with a model
description: Add non-deterministic, model-driven findings to the deterministic scanners you already run.
---

:::info At a glance
- **What it's for:** Have a model read your source, report vulnerabilities that rule-based scanners miss, and add those findings to the scanner results you already have.
- **Who it's for:** Teams that already run Semgrep, SonarQube, Trivy, MobSF or Threatlint's [security scanner](security-scanner.md) and want a second, different kind of coverage.
- **Before you start:** A configured [model provider](model-providers.md) and permission to send the repository's source to it.
:::

Threatlint can scan code non-deterministically. `threatlint code-scan` asks a model to read the repository with Threatlint's read-only inspection tools and report the vulnerabilities it finds. Threatlint checks each reported location against the source and adds the findings that hold up to your existing scanners' results, as JSON or SARIF.

It works better with a model that engages fully with security analysis of real code. Use Anthropic's Cyber Verification Program (CVP), OpenAI's Daybreak, or an ablated local model; see [Model access](#model-access).

## Deterministic and non-deterministic scanning

| | Deterministic scanners (baseline, Semgrep, Trivy, MobSF, SonarQube) | `threatlint code-scan` |
| --- | --- | --- |
| How it finds issues | Rules, patterns and vulnerability databases | A model reads the code and follows data across files |
| Same code, same result? | Yes | No: each run can report different findings, lines and severities |
| Strong at | Known patterns, known CVEs, secrets, repeatable policy gates | Missing authorization, business-logic flaws, multi-step data flows, flaws no rule describes |
| Weak at | Anything no rule describes | Repeatability and completeness: it can miss on the next run what it found on this one |
| Use as a gate | Yes, adopted deliberately | Warn first; treat its findings as review input |

The two kinds of scanning add to each other. Keep your deterministic scanners for repeatable coverage, and add model-driven scanning for what rules do not describe. Model-driven scanning does not replace them.

## Run a code scan

From the repository you want to scan:

```bash
threatlint code-scan --provider claude-code
threatlint code-scan src/api src/auth --provider claude --focus "authorization, SSRF"
threatlint code-scan --provider lmstudio --model YOUR_LOCAL_MODEL --passes 3
```

The provider flags are the same as for `threatlint run` (`--provider`, `--model`, `--api-key`, `--base-url`, `--bedrock-region`, `--foundry-resource` and `--daybreak-blue`); see [Choose a model provider](model-providers.md). Paths are relative to `--repo` (the current directory by default) and narrow the scan. Without paths the whole repository is scanned.

The model's progress streams to the terminal. The result is written to `threatlint-code-scan.json` in the current directory, or to the file you name with `--output`. Add `--sarif FILE` for SARIF 2.1.0 as well.

| Exit code | Meaning |
| --- | --- |
| `0` | At least one pass returned a usable result (the result's engine card says `completed` or `partial`) |
| `1` | No pass returned a usable result, an input was refused, or a model finding met `--fail-on` |

## What a scan examines

Every scan tells the model to examine a fixed table of 18 checks. A check is a named class of vulnerability. An id that starts with `broad-` is a sweep of a whole domain, including weaknesses that no other check names. Every other id is one weakness that the model traces in depth.

| Check | What it covers | CWEs | Why it is in the table |
| --- | --- | --- | --- |
| `sql-injection` | SQL injection | CWE-89, CWE-564 | Required minimum |
| `nosql-injection` | NoSQL injection | CWE-943 | Required minimum |
| `command-injection` | OS command and argument injection | CWE-78, CWE-88, CWE-77 | Required minimum |
| `code-injection` | Code, template and expression injection | CWE-94, CWE-95, CWE-96, CWE-1336, CWE-917, CWE-470 | Completes the injection family: `eval`, template and expression injection lead to code execution as directly as a shell command does. |
| `xxe` | XML external entities and entity expansion | CWE-611, CWE-776, CWE-827 | XML parsers read files and make requests for an attacker; it sits between `ssrf` and `path-traversal` and neither names it. |
| `insecure-deserialization` | Insecure deserialization | CWE-502 | A code-execution class that depends on who can supply the bytes, which takes reading a writer and a reader in different files. |
| `xss` | Cross-site scripting | CWE-79, CWE-80, CWE-83 | Required minimum |
| `ssrf` | Server-side request forgery | CWE-918 | Required minimum |
| `path-traversal` | Path traversal and unsafe file paths | CWE-22, CWE-23, CWE-36, CWE-73, CWE-98, CWE-59 | File reads, writes and archive extraction with attacker-influenced paths are among the most exploited flaws and belong to no other check. |
| `broken-access-control` | Broken access control | CWE-639, CWE-862, CWE-863, CWE-425, CWE-266, CWE-807 | The most common serious web flaw, and the one rules describe worst: a missing check is not a pattern. A model reading the handlers can see it. |
| `hardcoded-secrets` | Hardcoded secrets and default credentials | CWE-798, CWE-259, CWE-321, CWE-1392, CWE-1393, CWE-260, CWE-540 | The scanner already has a `secrets` category and redaction; a named check makes the model look, and trace what each secret opens. |
| `crypto-weak-hash` | Weak or fast hash used for a security purpose | CWE-328, CWE-916, CWE-759, CWE-760 | Required minimum |
| `broad-web-security` | Web security sweep | CWE-352, CWE-601, CWE-942, CWE-346, CWE-1021, CWE-113, CWE-614, CWE-1004, CWE-1275, CWE-434, CWE-525, CWE-489, CWE-209 | Required minimum |
| `broad-api-security` | API security sweep | CWE-639, CWE-862, CWE-915, CWE-213, CWE-306, CWE-770, CWE-918 | Required minimum |
| `broad-auth-security` | Authentication and session security sweep | CWE-347, CWE-384, CWE-613, CWE-640, CWE-307, CWE-288, CWE-304, CWE-620, CWE-204 | Login, session, token, reset and MFA flaws are neither web-layer nor API-shape issues, so the other sweeps would leave them to chance. |
| `broad-business-logic` | Business logic sweep | CWE-841, CWE-362, CWE-367, CWE-602, CWE-837, CWE-472, CWE-1284 | Workflow abuse, races and broken invariants are where model-driven scanning adds most over rules. |
| `broad-crypto-security` | Cryptography misuse sweep | CWE-327, CWE-326, CWE-323, CWE-329, CWE-1204, CWE-338, CWE-335, CWE-347, CWE-295, CWE-297, CWE-208, CWE-780, CWE-1240 | Required minimum |
| `broad-ai-security` | AI and LLM application security sweep | CWE-1427, CWE-1426, CWE-863, CWE-250, CWE-201, CWE-770 | Applications that call a model have their own flaws (prompt injection, model output reaching a sink, tool authority) that no other check names. |

The table lives in `src/threatlint/code_scan_checks.py`. The [vulnerability scanner](agents.md#appsec-vulnerability-scanner) agent works through the same checks; a test keeps its text equal to the table. A check is guidance for a model, not a rule: it tells the model what to trace and when not to report. It does not match code, and a model can still miss what a check describes.

```bash
threatlint code-scan --list-checks
threatlint code-scan --provider claude-code --check ssrf --check xss
```

`--list-checks` prints the table and exits without contacting a model. `--check ID` narrows a scan to the checks you name; repeat it for more. Without it, the model is asked to examine every check. An empty id or one that is not in the table is refused before a model is contacted. `--focus` still takes free text and only sets priorities.

The checks do not limit what the model reports. A finding that belongs to no check, such as LDAP or XPath injection, prototype pollution or a regular expression that an attacker can stall, is kept with the check `other`.

### What the result says about each check

Each finding carries a `check`: the id the model named, or else the check its CWE names, or else `other`. A finding the model files under `other` stays there. The `ai-code-scan` engine card lists every check that was asked for:

```json
"checks": [
  {"id": "sql-injection", "status": "examined", "passes": 2, "findings": 1},
  {"id": "xxe", "status": "notApplicable", "passes": 0, "findings": 0},
  {"id": "ssrf", "status": "notExamined", "passes": 0, "findings": 0}
]
```

| Status | Meaning |
| --- | --- |
| `examined` | At least one pass said it read the code this check concerns. `passes` counts those passes. A finding alone does not make a check examined |
| `notApplicable` | No pass examined it, and at least one said the code it was asked to scan has nothing the check could apply to |
| `notExamined` | No pass examined it or called it not applicable. The scan is then `partial`, and the card's `detail` names the checks. A pass that says nothing about a check counts as not having examined it |

`examined` is the model's own statement. It is not proof that the code has no such flaw.

### What the checks do not cover

- Vulnerable dependencies, infrastructure as code and CI/CD pipelines. Use the [security scanner](security-scanner.md) and the specialist agents for those.
- Secrets in the git history. The scan reads the files of the snapshot only.
- Running code. Nothing is executed, so no check proves that a flaw can be reached or exploited.

## How the model scans for each check

A rule-based scanner matches a pattern. The model works differently, and the same way for every check:

1. It maps the entry points and trust boundaries of the repository.
2. For each check it searches for the code that check concerns, with the read-only tools: the sinks, the parsers, the handlers.
3. It reads backwards from each place to where the value comes from, across files and through helpers, and looks for the control that should be on the way.
4. It reports a finding only with a line it can quote. Threatlint keeps the finding only when that line is in the file.

A finding quotes one line: the sink, or the existing line that lacks a control. The rest of the path, from the source to that line, is the model's description in `impact`, and Threatlint does not check it. The sections below say what the model looks for in each check, and where it is weak. They describe how a capable model works from the guidance in the table; a model may do less.

### `sql-injection`

The model locates places where SQL text is assembled and reads backwards to find where each interpolated value comes from, following wrappers and data-access helpers across files. It can recognise a value stored earlier and reused in a later query, and identifiers that cannot be bound. A finding needs the quoted sink line and a described path from an attacker-influenced source with no binding or allowlist. This is a judgement from reading code: no query is run, reachability is not proven, and repeated scans can differ. It is weak on long call chains and ORM internals; pair it with a taint-tracking analyser for full sink enumeration.

### `nosql-injection`

The model reads how request data is parsed and checks whether a field can arrive as an object or array instead of a string, then follows it into a filter, update document, pipeline or server-side script. That depends on the body parser, schema validation and typing in use, which pattern rules rarely model. A finding needs the quoted query call and the path showing an unvalidated, attacker-shaped value reaching it. The model cannot send a request, so operator injection is inferred, not proven, and results can vary between runs. It is weak when types are enforced in middleware or schemas defined elsewhere; confirm with a dynamic test.

### `command-injection`

The model finds process-execution calls and decides whether a shell interprets the command string or whether arguments are passed as a vector, then traces each dynamic part to its origin across files. It can reason about indirect inputs such as uploaded filenames, repository names or values saved earlier, and about options that make tools run other commands. A finding needs the quoted execution line and a described path from attacker-influenced data without allowlisting or option termination. Nothing is executed, so exploitability and reachability are judgements, and runs can differ. It is weak on wrapper libraries that hide shell use and on platform-specific quoting; a static analyser lists sinks better.

### `code-injection`

The model looks for evaluation sinks and, for template and expression engines, separates two cases pattern rules often conflate: input rendered as a variable inside a fixed template, and input used as the template or expression text itself. It traces the evaluated string to its origin, including templates or rules loaded from a store that users can edit. A finding needs the quoted sink and a path showing attacker influence over the evaluated text. No payload is run, so sandbox escapes and reachability are not proven, and output varies between runs. It is weak on frameworks that evaluate expressions implicitly and on reflection behind many layers.

### `xxe`

The model identifies each XML parser, reads how it is constructed and configured, and checks whether the document it parses can come from an attacker, including files and messages handled by libraries that parse XML internally. It relies on recalled knowledge of parser defaults per language and library to judge whether missing hardening matters. A finding needs the quoted parser creation or parse call and the path from untrusted input. Defaults change between versions and the model may not know the version in use, so it can be wrong in both directions; nothing is parsed or proven, and runs can differ. A deterministic rule set lists parser configurations more reliably.

### `insecure-deserialization`

The model finds deserialization calls and judges two things from the surrounding code: whether the format can construct arbitrary objects, and whether the serialized data crosses a trust boundary. It follows the data backwards through caches, queues, cookies and files, which often means reading a writer in one file and a reader in another. A finding needs the quoted deserialization call and the path showing who can supply or alter the bytes before any signature check or type restriction. It does not establish that a usable gadget chain exists, can misjudge whether a store is attacker-writable, proves nothing at runtime, and may vary between runs. Use a dependency scanner alongside.

### `xss`

The model reads handlers, templates and client scripts and follows a value from where it enters (request, database row, message event) to where it is written into a page. It decides which output context applies and whether the escaping fits that context, including auto-escaping that was switched off and values stored in one file and rendered in another. Each finding quotes the sink line and names the source. Nothing is executed, so a finding is a reasoned claim, not a working payload, and runs can differ. It is weak on minified bundles, long component chains, browser parsing quirks and policies set outside the repository such as CSP.

### `ssrf`

The model looks for places where the server makes an outbound request and works backwards to find who chooses the destination, including URLs saved earlier and fetched later by a job. It then reads the validation code and reasons about whether it can be bypassed: a check on the hostname string before resolution, redirects that are followed, or a validator that parses the URL differently from the client. Evidence is the quoted request call plus the path from the source. It sends no requests and cannot see egress rules, proxies or metadata service hardening, so reachability is unproven, and results can vary between runs.

### `path-traversal`

The model finds file system and archive calls and traces each path argument back to its origin, across helper functions and files, including names stored at upload time and used later. It reads any sanitizing code and judges whether it holds: the guidance asks for a path that is made canonical and then checked to be inside a fixed base directory. Evidence is the quoted file call; the source of the path is described. It opens no files and does not know the deployed layout, symlinks, permissions or sandboxing, can miss library-internal extraction behaviour, and may differ between runs.

### `broken-access-control`

Access control flaws are usually missing code, which pattern rules rarely catch. The model reads how the application establishes identity, tenant and role, then checks whether each handler, job and resolver that loads or changes an object by identifier binds it to the signed-in user, tenant and role. Evidence is the quoted line that lacks the check, plus a statement of what is absent. Rules enforced in a database, proxy or identity provider outside the repository can be missed, exploitability is not proven without role-based runtime tests, and results can vary between runs.

### `hardcoded-secrets`

The model reads source, configuration, scripts and pipeline files for literal values that act as credentials, and uses context a pattern cannot: the variable name, the call the value is passed to, and whether a real-looking default applies when an environment variable is missing. That separates a live database password from a placeholder or a public identifier. Evidence is the quoted line, with the secret replaced by [redacted], and the use of the value. The model cannot verify that a secret is live, reads no git history, varies between runs, and may miss high-entropy strings in large files, so run a deterministic secrets scanner with history support alongside.

### `crypto-weak-hash`

A pattern rule flags every MD5 or SHA-1 call. The model starts from the same calls, then reads what the digest is used for: it follows the value through wrappers and callers to see whether it becomes a stored password, a reset or session token, a signature, or an integrity check of untrusted data, and whether password hashes have a salt and work factor. Evidence is the hash call plus the security use. It runs no code, so it proves neither reachability nor exploitability, results vary between runs, and algorithms chosen by runtime configuration or inside dependencies can be missed. A deterministic rule alongside gives the full inventory.

### `broad-web-security`

This is a sweep, not one data flow. The model reads routing, middleware, session and server configuration to learn which protections apply globally, then inspects individual routes for exceptions: a handler exempted from CSRF checks, a redirect built from a parameter, a CORS policy that echoes the caller's origin. Most findings concern an absent control, so the model must quote the existing route or configuration line and show no global setting supplies it. It sees no live responses or headers added by a CDN, gateway or proxy outside the repository, a sweep is not exhaustive, and runs can differ. Confirm header and cookie findings at runtime.

### `broad-api-security`

The model inventories the API surface from route tables, controllers, GraphQL schemas and resolvers, proto definitions and socket handlers. For each operation it follows the request through middleware into the handler and data layer and asks what ties the caller to the object, the fields read or written, and the function. It quotes handler code where that control is absent or differs from sibling operations. It reads code only: gateway rules, rate limits and deployments outside the repository are invisible, it cannot prove reachability or exploitability, and results can vary between runs. Pair it with spec linting and runtime testing.

### `broad-auth-security`

The model reads authentication flows as sequences of steps, not single lines: where a credential or token enters, how it is verified, what state is created and when it ends. It checks each verification call for the options that matter, such as accepted algorithms, issuer and audience, and whether a later step can be reached without the earlier ones. Evidence is the quoted verification code and the configuration it reads. Identity provider settings, secret strength and deployed cookie flags outside the repository are invisible. It does not prove exploitability or lockout behavior, and results can vary between runs, so keep deterministic rules and runtime tests.

### `broad-business-logic`

Logic flaws are code that is syntactically safe and only wrong relative to what the business intends, so pattern rules seldom find them. The model infers the intended rule from names, comments, tests, validation code and sibling flows, then reads the handler and data layer to see whether the server enforces it under reordering, repetition and concurrency. Evidence is the quoted line that acts on a value, with a description of where the value is read and that no recomputation, lock or constraint lies between. Intent is inferred, so findings need human confirmation, races need a concurrent test to prove, and results can vary between runs.

### `broad-crypto-security`

The model lists where the code encrypts, signs, verifies, derives keys, generates random values or opens TLS connections, then reads backwards from each call to each parameter's origin. That lets it notice a key or IV defined as a constant in another file, a nonce that is fixed, a token built from a non-cryptographic generator, a MAC compared with ordinary equality, or a JWT check that accepts any algorithm. Evidence is the call and the origin of the weak parameter. Reading code only, it cannot see deploy-time keys or infrastructure TLS settings, proves no exploit, and can differ between runs. A deterministic scanner is better for algorithm and key-size inventories.

### `broad-ai-security`

The model locates calls to LLM providers and agent frameworks, then reads how each prompt is assembled and what the application does with the reply. It treats text an outsider can influence, including retrieved documents, tool results and stored memory, as attacker-controlled, and treats model output as untrusted input to whatever consumes it. It reports where that output reaches a dangerous sink or a tool with more authority than the requesting user, quoting the line where it arrives. It cannot measure how a given model responds to an injection or prove exploitability, and results can vary between runs, so add adversarial runtime testing.

## Add the findings to your existing scanners

### Threatlint's security scanner

Merge a code scan into a [security scanner](security-scanner.md) result to see both kinds of findings, and their coverage, in one file:

```bash
threatlint security-scanner scan --repo . --engine semgrep --engine trivy > ../scan.json
threatlint code-scan --repo . --provider claude-code --merge ../scan.json --output ../combined.json
```

Write the scanner JSON outside the repository, so it is not part of the next snapshot.

The merged result keeps every deterministic finding and engine card, and adds an `ai-code-scan` card. Each model finding lists in `corroboratedBy` the other engines that reported the same CWE within three lines. The card's `novel` count is the number of model findings that no other engine reported. A merge refuses a scan of another commit. When the file contents differ, `contentMatch` is `false` and a coverage limitation says so. Merging again replaces the earlier code scan.

### SARIF consumers such as GitHub code scanning

```bash
threatlint code-scan --provider claude --sarif threatlint-ai.sarif --output threatlint-ai.json
```

Upload the SARIF with its own category, next to the SARIF your other tools produce:

```yaml
- run: threatlint code-scan --provider claude --sarif threatlint-ai.sarif --output threatlint-ai.json
  env:
    ANTHROPIC_API_KEY: ${{ secrets.ANTHROPIC_API_KEY }}
- uses: github/codeql-action/upload-sarif@536ab0cf61cdc964bbc218ac93b5274e7c297b2c # v4.39.7
  with:
    sarif_file: threatlint-ai.sarif
    category: threatlint-ai-code-scan
```

Each engine in the result becomes its own SARIF run. Model results carry `deterministic: false`, their check, their pass agreement and the model's own confidence in their properties, plus a stable `threatlintFingerprint/v1`.

## Why results vary, and how to use that

Every pass is an independent model run over the same snapshot. `--passes N` runs up to five. Reports of the same flaw (same file and CWE, within three lines) become one finding, with `agreement` recording how many passes reported it, for example `{"passes": 2, "of": 3}`. More passes find more, and cost more.

Agreement helps you decide what to look at first. It is not proof: passes of one model can repeat one mistake.

`--fail-on` defaults to `none`. Leave it there until you know how a model behaves on your code. A gate that depends on a model run can pass one day and fail the next on unchanged code.

The engine card records the provider, the model and a `promptDigest`, so you can tell which configuration produced a result. The digest changes when `--check` changes the checks the model reads.

## What Threatlint checks

- **The file exists in the scan.** Each reported file must be in the bounded snapshot the security scanner also uses (supported text files up to 1 MB, at most 10,000 files and 100 MB) and inside the paths you asked for. Anything else is rejected as `outsideScope`.
- **The quoted code exists.** Each finding must quote code from its file. The finding moves to the quoted line nearest the line the model gave. A quote that is not in the file rejects the finding as `quoteNotFound`. Entries that are not findings, and findings whose title holds only spaces or NUL characters, are rejected as `invalid`; a missing or empty title gets a default title. NUL characters are removed from the title, impact and recommendation.
- **Secrets stay redacted.** Snippets and text pass through the guard's secret patterns, and secret findings show no snippet.
- **Labels stay honest.** Every finding is `MODEL_REPORTED`, with `deterministic: false`. `modelConfidence` keeps the model's own `CONFIRMED`, `PLAUSIBLE` or `THEORETICAL` label.

Rejections are counted on the engine card, never listed as findings.

Threatlint does not check exploitability, runtime reachability or completeness. A quote match proves only that the code exists. No findings means the model reported nothing it could quote. It is not a security approval.

## Model access

Code scanning works better when the model engages fully with security analysis of real code. General-purpose models sometimes decline, hedge or stop early when they are asked to find vulnerabilities, and that refusal can look like a clean scan. Threatlint reports a pass with no findings block as failed, not clean, but it cannot recover findings that a model held back.

Results improve with one of these:

- **Anthropic's Cyber Verification Program (CVP).** Verified security organizations and researchers get Claude with reduced real-time cyber safeguards for defensive, dual-use work. See [real-time cyber safeguards on Claude](https://support.claude.com/articles/14604842-real-time-cyber-safeguards-on-claude) for the program and how to apply. Then scan with the approved account, for example `--provider claude` with its API key, or `--provider claude-code` signed in to it.
- **OpenAI's Daybreak.** With approved Daybreak Blue access, use `--provider daybreak`, `--provider daybreak-bedrock`, or `--provider codex --daybreak-blue`. See [Daybreak Blue](model-providers.md#daybreak-blue).
- **An ablated local model.** An open-weight model whose refusal behaviour has been ablated ("abliterated"), served by LM Studio or another OpenAI-compatible server: `--provider lmstudio --model YOUR_MODEL`. The source never leaves your machine. Ablation can reduce a model's accuracy and removes other safety behaviour along with refusals. Choose a capable base model, keep it local, and review its findings like any other.

Installing Threatlint or choosing a provider does not grant CVP or Daybreak access; each program approves its own applicants. Stay within each provider's usage policies. The code scanner is analysis-only: it asks for defensive findings and fixes, not exploits.

## Limits

- Results vary between runs, and one run is not complete coverage.
- Each pass is a full agentic review, so cost and time grow with repository size and the number of passes. Use paths and `--focus` to narrow a scan.
- The source and inspected evidence go to the provider you select. A local model keeps them on your machine.
- In the app, **Review code → Run scanners** runs it when you tick **Model code scan**: see [Run a security scan](security-scanner.md#add-the-model-code-scan). There it runs one pass over every check, with your own model of any provider whose key goes to the provider's own address; the limits are listed there. The MCP `start_scan` tool starts it with `modelScan`, and takes `checks` to narrow it.

**Next:** [Run a security scan](security-scanner.md) for deterministic coverage, or [triage findings](finding-intelligence.md) once you have both.
