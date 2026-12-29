"""The checks a model-driven code scan examines: a closed, read-only table.

Each row is one named class of vulnerability. `threatlint code-scan` puts every selected row into the model's
instructions (what to trace, and when not to report), asks the model to say which rows it examined, and files
each finding under one row. An id that starts with `broad-` is a sweep of a whole domain, including weaknesses no
other row names; every other id is one weakness traced in depth.

A row is guidance for a model, not a rule: it does not match code, and a model can miss what a row describes.
`find` returns None for an id no row owns; `select` refuses one.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass

# The check of a finding that belongs to no row.
OTHER = "other"
BROAD = "broad-"


@dataclass(frozen=True)
class Check:
    """One row. cwe lists the CWE ids that are this weakness, most specific first; look_for and not_when are
    the sentences the model reads."""

    id: str
    title: str
    cwe: tuple[str, ...]
    look_for: str
    not_when: str

    @property
    def broad(self) -> bool:
        return self.id.startswith(BROAD)


# Single weaknesses first, then the sweeps. The order is the order the model reads them in.
CHECKS: tuple[Check, ...] = (
    Check(
        id="sql-injection",
        title="SQL injection",
        cwe=("CWE-89", "CWE-564"),
        look_for=(
            "Trace request, header, file, queue and stored database values into SQL text built by "
            "concatenation, formatting or interpolation: raw ORM queries, query-builder raw fragments, "
            "dynamic SQL inside stored procedures, and unbindable parts such as ORDER BY, table or column "
            "names, LIMIT. Follow helpers across files. Report when neither parameter binding nor an "
            "allowlist intervenes."
        ),
        not_when=(
            "Values are bound as parameters, or the interpolated fragment is a constant, a numerically parsed "
            "value or an allowlist choice. Building placeholder lists is safe; manual quote escaping is not."
        ),
    ),
    Check(
        id="nosql-injection",
        title="NoSQL injection",
        cwe=("CWE-943",),
        look_for=(
            "Trace request bodies, bracket-syntax query strings and stored values into document, key-value, "
            "search or graph queries where the attacker controls structure, not only a value: objects used as "
            "filters or updates, operator keys ($ne, $regex, $where), aggregation stages, server-side "
            "scripts, string-built Cypher or search DSL. Report when type or schema enforcement is missing."
        ),
        not_when=(
            "The value is cast or validated to a scalar type, a schema rejects objects and operator keys, or "
            "the parser in use cannot produce nested objects for that field."
        ),
    ),
    Check(
        id="command-injection",
        title="OS command and argument injection",
        cwe=("CWE-78", "CWE-88", "CWE-77"),
        look_for=(
            "Trace request data, filenames, archive entries, branch names, environment values and stored "
            "fields into process execution: shell strings (system, popen, backticks, shell=True), the program "
            "name, and argument vectors where input can become an option or reach a nested interpreter (sh "
            "-c, ssh, git, find). Report when no fixed argument list, allowlist or -- separator exists."
        ),
        not_when=(
            "Command and arguments are constants, or input is one argument in a shell-free vector, after -- "
            "or unable to start with a dash, to a program that never re-interprets it."
        ),
    ),
    Check(
        id="code-injection",
        title="Code, template and expression injection",
        cwe=("CWE-94", "CWE-95", "CWE-96", "CWE-1336", "CWE-917", "CWE-470"),
        look_for=(
            "Trace attacker-influenced data into anything that evaluates it as code: eval, Function, string "
            "timers, script engines, dynamic import or reflection, expression languages (SpEL, OGNL), and "
            "template engines where input becomes template source, not a variable. Include stored templates, "
            "user-editable rules and generated code files run later. Report when no strict allowlist exists; "
            "sandboxes rarely suffice."
        ),
        not_when=(
            "Input is passed only as data to a fixed template or expression, or the evaluated text is a "
            "constant or deployment configuration that no application user can change."
        ),
    ),
    Check(
        id="xxe",
        title="XML external entities and entity expansion",
        cwe=("CWE-611", "CWE-776", "CWE-827"),
        look_for=(
            "Find every XML parse of untrusted input: uploads, SOAP, SAML, SVG, office documents, XSLT and "
            "schema validation. Identify each parser, transformer or validator and its configuration: DOCTYPE "
            "allowed, general or parameter entities, external DTD loading, XInclude, expansion limits. Follow "
            "shared factories. Report when entity resolution is enabled, or hardening is absent and defaults "
            "are unsafe."
        ),
        not_when=(
            "The parser disables DOCTYPE or external entities, is safe by default in the pinned version, or "
            "parses only application-owned XML. An XML parse alone is not a finding."
        ),
    ),
    Check(
        id="insecure-deserialization",
        title="Insecure deserialization",
        cwe=("CWE-502",),
        look_for=(
            "Trace untrusted bytes (request bodies, cookies, caches, queue messages, uploads, model files, "
            "stored blobs) into deserializers that can instantiate arbitrary types or run code: pickle, "
            "unsafe YAML load, Java ObjectInputStream, XMLDecoder, XStream, .NET BinaryFormatter, PHP "
            "unserialize and phar paths, polymorphic JSON typing. Report when no integrity check, type "
            "allowlist or data-only format protects it."
        ),
        not_when=(
            "The format is data-only (plain JSON, safe YAML loader, schema-bound protobuf), the payload is "
            "authenticated with a server-held key before parsing, or it never crosses a trust boundary."
        ),
    ),
    Check(
        id="xss",
        title="Cross-site scripting",
        cwe=("CWE-79", "CWE-80", "CWE-83"),
        look_for=(
            "Trace request data, stored records, third-party responses, uploaded file content and DOM sources "
            "(location, postMessage, storage) into HTML, attribute, script, URL or CSS contexts: raw or "
            "safe-marked template output, innerHTML, document.write, dangerouslySetInnerHTML, v-html, eval, "
            "href/src. Follow stored values from write to render. Report missing or wrong-context encoding, "
            "absent sanitization, or unvalidated javascript: URLs."
        ),
        not_when=(
            "The sink is auto-escaped by the template engine or framework for that exact context, a text-only "
            "API (textContent), a non-HTML response with an explicit content type, or a constant."
        ),
    ),
    Check(
        id="ssrf",
        title="Server-side request forgery",
        cwe=("CWE-918",),
        look_for=(
            "Trace user-controlled URLs, hosts or ports (parameters, headers, webhooks, import-by-URL, stored "
            "settings) into server-side HTTP clients, sockets, headless browsers and document fetchers. "
            "Report when neither an exact host allowlist nor a block of internal and metadata addresses on "
            "the resolved IP exists, or it is bypassable: redirects, other schemes, alternate IP encodings, "
            "DNS rebinding, parser disagreement."
        ),
        not_when=(
            "The scheme and host are constants or operator-set configuration and user input fills only an "
            "encoded path segment or query value, or the request is issued by the browser."
        ),
    ),
    Check(
        id="path-traversal",
        title="Path traversal and unsafe file paths",
        cwe=("CWE-22", "CWE-23", "CWE-36", "CWE-73", "CWE-98", "CWE-59"),
        look_for=(
            "Trace filenames, paths, archive entry names and link targets, upload names, template or include "
            "names and stored path values into file open, read, write, delete, send-file, include/require and "
            "extraction calls. Report when the joined path is not canonicalized and verified inside a fixed "
            "base directory, including absolute paths, encoded or alternate separators and symlinks."
        ),
        not_when=(
            "The path is a constant, a server-generated identifier or an allowlist lookup, reduced to a "
            "basename, or resolved and checked against the base directory by separator-aware comparison or "
            "safe-join helper."
        ),
    ),
    Check(
        id="broken-access-control",
        title="Broken access control",
        cwe=("CWE-639", "CWE-862", "CWE-863", "CWE-425", "CWE-266", "CWE-807"),
        look_for=(
            "For each handler, job, export or resolver touching a resource by request-supplied or stored id, "
            "key or filename, confirm the query or a prior check binds it to the authenticated user, tenant "
            "and role. Flag missing or post-action checks, unchecked verbs or child objects, client-supplied "
            "role or tenant fields, client-only enforcement, unguarded admin functions."
        ),
        not_when=(
            "Authorization is enforced by middleware, decorator, policy class, row-level security or a "
            "caller-scoped query on that path. Skip resources public by design and ids derived from the "
            "session."
        ),
    ),
    Check(
        id="hardcoded-secrets",
        title="Hardcoded secrets and default credentials",
        cwe=("CWE-798", "CWE-259", "CWE-321", "CWE-1392", "CWE-1393", "CWE-260", "CWE-540"),
        look_for=(
            "Find literal passwords, API keys, tokens, private keys, credentialed connection strings and "
            "default accounts in source, config, scripts, CI, container files and docs, including encoded or "
            "split literals. Trace each to its use: what it authenticates to, whether it ships, and whether "
            "it is the fallback when an environment variable or secret store is absent."
        ),
        not_when=(
            "Value is a placeholder, vendor-documented example key, public key or publishable client "
            "identifier, fixture for a local-only test service, or only a reference to an environment "
            "variable or secret store."
        ),
    ),
    Check(
        id="crypto-weak-hash",
        title="Weak or fast hash used for a security purpose",
        cwe=("CWE-328", "CWE-916", "CWE-759", "CWE-760"),
        look_for=(
            "Find digest calls and trace the output across files. Report MD5, SHA-1 or CRC used for "
            "signatures, tokens or integrity of attacker-influenced data, and any fast or unsalted hash "
            "(SHA-2 included) that stores or compares passwords or other low-entropy secrets, which need a "
            "salted, work-factored KDF. Follow wrappers, config-selected algorithm names and legacy-hash "
            "login fallbacks."
        ),
        not_when=(
            "Digest has no security purpose: cache keys, ETags, deduplication, accidental-corruption "
            "checksums, or an API flagged non-security. Also not SHA-2 or SHA-3 over high-entropy input, HMAC "
            "used as a MAC, or test fixtures."
        ),
    ),
    Check(
        id="broad-web-security",
        title="Web security sweep",
        cwe=(
            "CWE-352",
            "CWE-601",
            "CWE-942",
            "CWE-346",
            "CWE-1021",
            "CWE-113",
            "CWE-614",
            "CWE-1004",
            "CWE-1275",
            "CWE-434",
            "CWE-525",
            "CWE-489",
            "CWE-209",
        ),
        look_for=(
            "Web layer: state-changing routes (including GET) lacking CSRF defence, redirects to "
            "user-supplied targets, credentialed CORS reflecting origins, cookies lacking "
            "Secure/HttpOnly/SameSite, HTML responses missing framing, CSP or nosniff headers, request data "
            "in response headers, Host or forwarded headers trusted in links, unsafe upload type or storage, "
            "cacheable sensitive responses, debug or verbose-error exposure, and unlisted web weaknesses."
        ),
        not_when=(
            "The control is supplied globally by middleware, framework default or in-repository proxy "
            "configuration; or, for CSRF only, the route authenticates solely by an Authorization header, "
            "never cookies or ambient credentials."
        ),
    ),
    Check(
        id="broad-api-security",
        title="API security sweep",
        cwe=("CWE-639", "CWE-862", "CWE-915", "CWE-213", "CWE-306", "CWE-770", "CWE-918"),
        look_for=(
            "Inventory every route, resolver, RPC method and socket handler, including old and debug ones. "
            "Trace caller identity to object, fields and function: unowned client ids, bodies bound to "
            "models, whole records serialized, missing authentication or role checks, unbounded size, batch "
            "or depth, client URLs fetched, upstream responses trusted, automatable sensitive flows, "
            "per-message socket authorization."
        ),
        not_when=(
            "The control runs elsewhere on the same path: middleware, interceptor, decorator, in-repo gateway "
            "config, scoped query or policy layer. Skip intentionally public operations and fields."
        ),
    ),
    Check(
        id="broad-auth-security",
        title="Authentication and session security sweep",
        cwe=(
            "CWE-347",
            "CWE-384",
            "CWE-613",
            "CWE-640",
            "CWE-307",
            "CWE-288",
            "CWE-304",
            "CWE-620",
            "CWE-204",
        ),
        look_for=(
            "Read login, session, token, reset, MFA and OAuth/OIDC flows. Flag JWTs accepted without "
            "signature, pinned algorithm, expiry, issuer or audience checks; sessions not rotated at login or "
            "revoked at logout and password change; guessable, reusable or unexpiring reset tokens; skippable "
            "MFA steps; missing OAuth state, PKCE or exact redirect matching; unlimited attempts; account "
            "enumeration."
        ),
        not_when=(
            "A maintained library or identity provider validates by default and the code does not disable it. "
            "Skip test fixtures, deliberately public endpoints and decode-only reads after verification."
        ),
    ),
    Check(
        id="broad-business-logic",
        title="Business logic sweep",
        cwe=("CWE-841", "CWE-362", "CWE-367", "CWE-602", "CWE-837", "CWE-472", "CWE-1284"),
        look_for=(
            "Identify each money, credit, stock, entitlement, coupon or state-machine flow and its invariant. "
            "Flag client-supplied prices, totals, discounts or status; steps callable out of order; negative, "
            "fractional or overflowing quantities; check-then-act without transaction, lock or atomic update; "
            "replayed requests or unsigned webhooks applied twice; refunds exceeding payments; limits "
            "enforced only in the UI."
        ),
        not_when=(
            "The server recomputes or revalidates the value, or a constraint, transaction, lock or "
            "idempotency key enforces the invariant. Do not report rules you only assume the business wants."
        ),
    ),
    Check(
        id="broad-crypto-security",
        title="Cryptography misuse sweep",
        cwe=(
            "CWE-327",
            "CWE-326",
            "CWE-323",
            "CWE-329",
            "CWE-1204",
            "CWE-338",
            "CWE-335",
            "CWE-347",
            "CWE-295",
            "CWE-297",
            "CWE-208",
            "CWE-780",
            "CWE-1240",
        ),
        look_for=(
            "Inventory every encrypt, sign, verify, derive, random and TLS call, then trace each parameter "
            "across files: key, IV, nonce, salt, seed, algorithm. Report constants, reuse, non-cryptographic "
            "generators for security values, ECB or unauthenticated ciphertext, weak KDFs or key sizes, "
            "unpinned JWT algorithms, skipped signature checks, non-constant-time MAC compares, disabled "
            "certificate or hostname verification, home-made schemes."
        ),
        not_when=(
            "Value is not security-relevant (jitter, sampling, display IDs), code is test-only, or "
            "verification is disabled only on a path that cannot be enabled in production by configuration."
        ),
    ),
    Check(
        id="broad-ai-security",
        title="AI and LLM application security sweep",
        cwe=("CWE-1427", "CWE-1426", "CWE-863", "CWE-250", "CWE-201", "CWE-770"),
        look_for=(
            "At every model call, trace untrusted text into prompts: user input, retrieved documents, web "
            "content, tool results, memory. Trace model output into shell, SQL, eval, HTML, markdown, paths, "
            "URLs, tools. Flag tools exceeding the user's authority or approval, retrieval or memory without "
            "tenant filters, secrets or personal data sent to providers, unbounded tokens or loops."
        ),
        not_when=(
            "Injection has no consequence: output is shown only as escaped text to the same user and reaches "
            "no tool, sink, secret or other tenant's data. Skip constant prompts."
        ),
    ),
)


def find(check_id: object) -> Check | None:
    """The row with this id, or None."""
    return next((check for check in CHECKS if check.id == check_id), None)


def select(ids: Sequence[str] = ()) -> tuple[Check, ...]:
    """The rows these ids name, in table order; every row when none is named. An unknown id raises ValueError."""
    wanted = {str(value).strip().lower() for value in ids}
    if "" in wanted:
        raise ValueError("A check id is empty. `threatlint code-scan --list-checks` lists them.")
    unknown = sorted(wanted - {check.id for check in CHECKS})
    if unknown:
        raise ValueError(
            f"Unknown check: {', '.join(unknown)}. `threatlint code-scan --list-checks` lists them."
        )
    return tuple(check for check in CHECKS if not wanted or check.id in wanted)


def for_cwes(cwes: Sequence[str], checks: Sequence[Check] = CHECKS) -> str:
    """The id of the row these CWE ids name, or "". The first CWE decides before the next one does, and a
    single weakness before a sweep."""
    ordered = sorted(checks, key=lambda check: check.broad)
    for cwe in cwes:
        for check in ordered:
            if cwe in check.cwe:
                return check.id
    return ""


def guidance(checks: Sequence[Check] = CHECKS) -> str:
    """One line per row, as the model reads it."""
    return "\n".join(
        f"- `{check.id}` ({check.title}; {', '.join(check.cwe)}): {check.look_for} "
        f"Not a finding: {check.not_when}"
        for check in checks
    )
