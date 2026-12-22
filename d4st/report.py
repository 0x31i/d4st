"""d4st engagement report — self-contained, client-grade HTML deliverable.

Light, print/PDF-ready (Cmd-P → Save as PDF), zero dependencies. Replaces a commercial
DAST report. NO grade — severity distribution + plain-language posture, never a scorecard.

Core principle: MAXIMUM DETAIL. Every field the pipeline collected for a finding is
displayed — instance reasoning, payload, detection + confidence, verification verdict, the
FULL request/response attack sequence, raw tool output, repro curl, CWE/CAPEC/OWASP
classifications, authoritative references, remediation, and the URL it landed on. Nothing
collected is summarized away.

    d4st report scan.json -o report.html \
        --client "Example Corp" --ref ACME-2026-01 --prepared-by "Your Security Team"

See docs/report-plan.md.
"""
from __future__ import annotations

import html as _html
import re
from collections import Counter, OrderedDict

# ---- vulnerability knowledge base (category -> title/severity/cwe/owasp/desc/fix) ----
VULN_META: dict[str, dict] = {
    "sql-injection": dict(
        title="SQL Injection", severity="critical", cwe="CWE-89", owasp="A03:2021 Injection",
        desc="User input is concatenated into a SQL query, letting an attacker read, modify, or "
             "destroy database contents and often bypass authentication.",
        fix="Use parameterised queries / prepared statements everywhere; never build SQL by string "
            "concatenation. Apply least-privilege DB accounts and validate input types."),
    "command-injection": dict(
        title="OS Command Injection", severity="critical", cwe="CWE-78",
        owasp="A03:2021 Injection",
        desc="User input reaches an operating-system shell, allowing arbitrary command execution "
             "on the server (full host compromise).",
        fix="Avoid shelling out with user input. Use language-native APIs; if a command is "
            "unavoidable, pass arguments as an array (no shell), and strictly allow-list values."),
    "file-inclusion": dict(
        title="File Inclusion / Path Traversal", severity="high", cwe="CWE-98 / CWE-22",
        owasp="A03:2021 Injection",
        desc="A file path derived from user input lets an attacker read arbitrary server files "
             "(config, credentials) or, with a writable log/upload, execute code.",
        fix="Never pass user input to file/include APIs. Map requests to a fixed allow-list of "
            "resources; canonicalise and confine paths to an intended base directory."),
    "rfi": dict(
        title="Remote File Inclusion / SSRF", severity="critical", cwe="CWE-98 / CWE-918",
        owasp="A10:2021 SSRF",
        desc="The server fetches an attacker-controlled URL, enabling remote code inclusion or "
             "server-side request forgery into internal networks.",
        fix="Disable remote includes. Validate and allow-list outbound destinations; block "
            "internal ranges and cloud metadata endpoints."),
    "ssrf": dict(
        title="Server-Side Request Forgery", severity="high", cwe="CWE-918", owasp="A10:2021 SSRF",
        desc="The application can be induced to make requests to attacker-chosen destinations, "
             "reaching internal services or cloud metadata.",
        fix="Allow-list outbound hosts, resolve+pin DNS, and block link-local / internal ranges "
            "and 169.254.169.254."),
    "xss": dict(
        title="Cross-Site Scripting (XSS)", severity="high", cwe="CWE-79",
        owasp="A03:2021 Injection",
        desc="Untrusted input is reflected/stored into a page (or a DOM sink) and executes in "
             "victims' browsers — session theft, account takeover, defacement.",
        fix="Context-aware output encoding, a strict Content-Security-Policy, and framework "
            "auto-escaping. For DOM XSS, avoid dangerous sinks (innerHTML, document.write)."),
    "open-redirect": dict(
        title="Open Redirect", severity="medium", cwe="CWE-601",
        owasp="A01:2021 Broken Access Control",
        desc="A redirect target is taken from user input, letting attackers craft trusted-looking "
             "links that bounce victims to malicious sites (phishing, token theft).",
        fix="Redirect only to a server-side allow-list of paths; never redirect to a raw "
            "user-supplied absolute URL."),
    "web-cache-poisoning": dict(
        title="Web Cache Poisoning", severity="high", cwe="CWE-349 / CWE-444",
        owasp="A05:2021 Security Misconfiguration",
        desc="An unkeyed request input (e.g. X-Forwarded-Host) is reflected into a response that is "
             "then cached, so a poisoned response can be served to every user who requests the same "
             "cached URL - enabling stored XSS, malicious redirection, or denial of service at scale.",
        fix="Exclude untrusted/unkeyed headers from responses, or add them to the cache key. Do not "
            "reflect Host / X-Forwarded-* into responses; normalise the cache key and set "
            "Cache-Control appropriately."),
    "xxe": dict(
        title="XML External Entity (XXE) Injection", severity="high", cwe="CWE-611",
        owasp="A05:2021 Security Misconfiguration",
        desc="An XML parser resolves attacker-controlled external entities, enabling server-side "
             "file disclosure, server-side request forgery to internal services, and in some "
             "parsers denial of service. Confirmed out-of-band: the parser fetched an entity URL "
             "pointing at our listener.",
        fix="Disable DOCTYPE / external-entity and external-DTD processing in every XML parser "
            "(set FEATURE_SECURE_PROCESSING, disallow-doctype-decl, external-general/parameter "
            "entities off). Prefer a hardened parser configuration or a non-XML format."),
    "nosql-injection": dict(
        title="NoSQL Injection", severity="high", cwe="CWE-943",
        owasp="A03:2021 Injection",
        desc="User input is interpreted as part of a NoSQL query (e.g. MongoDB operators like $ne / "
             "$gt or a JS $where clause), letting an attacker bypass authentication or read/alter "
             "documents.",
        fix="Never build queries from raw input; cast/validate types, reject query operators in "
            "user fields, and use the driver's parameterised query API. Disable server-side JS ($where)."),
    "ldap-injection": dict(
        title="LDAP Injection", severity="high", cwe="CWE-90",
        owasp="A03:2021 Injection",
        desc="User input is concatenated into an LDAP filter, letting an attacker alter the filter "
             "logic (e.g. inject '*' or ')(' ) to bypass authentication or enumerate directory data.",
        fix="Escape LDAP special characters per RFC 4515, validate input, and bind with "
            "least-privilege accounts; prefer parameterised directory APIs."),
    "parameter-pollution": dict(
        title="HTTP Parameter Pollution", severity="medium", cwe="CWE-235",
        owasp="A03:2021 Injection",
        desc="The application merges duplicate request parameters (e.g. reflects both values), so an "
             "attacker can override values or smuggle input past validation/WAF layers that only "
             "inspect the first occurrence.",
        fix="Normalise duplicate parameters server-side (reject or take a single defined occurrence); "
            "ensure validation and the consuming code see the same value."),
    "xpath": dict(
        title="XPath Injection", severity="high", cwe="CWE-643",
        owasp="A03:2021 Injection",
        desc="User input is concatenated into an XPath query used to select nodes from XML data, "
             "letting an attacker alter the query logic to bypass authentication or read arbitrary "
             "nodes (often the whole XML document, including credentials).",
        fix="Use parameterised XPath (variable binding) instead of string concatenation; validate "
            "and escape input, and prefer a vetted XPath library's parameter API."),
    "weak-session": dict(
        title="Session Token / Credential Exposed in URL", severity="medium",
        cwe="CWE-598 / CWE-384", owasp="A07:2021 Identification and Authentication Failures",
        desc="A session identifier or credential is carried in the URL (query string or redirect "
             "target). URLs leak through Referer headers, shared links, browser history, and "
             "proxy/server access logs, exposing the token to session hijacking.",
        fix="Carry session tokens in cookies (HttpOnly, Secure, SameSite) or the Authorization "
            "header, never in the URL. Never place credentials or session tokens in redirect "
            "targets; rotate any token that has been exposed in a URL."),
    "csrf": dict(
        title="Cross-Site Request Forgery", severity="medium", cwe="CWE-352",
        owasp="A01:2021 Broken Access Control",
        desc="State-changing requests lack anti-CSRF protection, so a malicious page can force a "
             "logged-in victim's browser to perform actions on their behalf.",
        fix="Require a per-session anti-CSRF token on state-changing requests, set SameSite=Lax/"
            "Strict on session cookies, and validate Origin/Referer."),
    "bola": dict(
        # Access-control / authorization bypass on protected data → High (not Critical): an
        # authorization flaw exposes data but is not, by itself, remote code execution or a
        # pre-auth credential mint. Severity_for() keeps this High when verified.
        title="Broken Object-Level Authorization (BOLA/IDOR)", severity="high", cwe="CWE-639",
        owasp="API1:2023 BOLA",
        desc="One user's identity can read or modify another user's object by changing an ID — the "
             "#1 API risk. In healthcare this is direct cross-patient record access.",
        fix="Enforce per-object ownership checks server-side on EVERY request (not just "
            "authentication). Never trust a client-supplied object identifier alone."),
    "mass-assignment": dict(
        title="Mass Assignment / Privilege Escalation", severity="high", cwe="CWE-915",
        owasp="API3:2023 Broken Object Property Level Authorization",
        desc="The server binds client-supplied fields it should ignore (e.g. admin=true), letting "
             "a user escalate their own privileges.",
        fix="Bind only an explicit allow-list of writable fields; never mass-bind request bodies "
            "to internal models. Keep privilege fields server-controlled."),
    "api-contract": dict(
        title="API Contract / Schema Violation", severity="low", cwe="CWE-20",
        owasp="API8:2023 Security Misconfiguration",
        desc="Endpoints deviate from their own OpenAPI contract (server errors on valid input, "
             "undocumented responses) — often the surface for deeper bugs.",
        fix="Validate requests/responses against the schema; return documented status codes; fix "
            "the 500s (they frequently mask injection or logic flaws)."),
    "api-fuzz": dict(
        title="API Fuzzing Failure", severity="low", cwe="CWE-20",
        owasp="API8:2023 Security Misconfiguration",
        desc="Property-based fuzzing of the API contract surfaced failures (schema breaks, server "
             "errors) on generated inputs.",
        fix="Add input validation and robust error handling; ensure the implementation matches the "
            "published schema."),
    "auth": dict(
        title="Broken Authentication (JWT)", severity="critical", cwe="CWE-347",
        owasp="API2:2023 Broken Authentication",
        desc="A weak or forgeable authentication token (e.g. a JWT signed with a guessable secret) "
             "lets an attacker mint tokens for any user, including admins.",
        fix="Sign JWTs with a long random secret (or asymmetric keys); reject alg=none and "
            "algorithm-confusion; rotate secrets and keep them out of source."),
    "misconfiguration": dict(
        title="Security Misconfiguration", severity="medium", cwe="CWE-16",
        owasp="A05:2021 Security Misconfiguration",
        desc="Missing hardening — security headers, permissive CORS, verbose errors, exposed panels "
             "— that weakens the app's defensive posture.",
        fix="Set the standard security headers (CSP, HSTS, X-Content-Type-Options), tighten CORS "
            "to known origins, and disable verbose error output in production."),
    "pii-disclosure": dict(
        title="Sensitive Data / PII Exposure", severity="high", cwe="CWE-200",
        owasp="A01:2021 Broken Access Control",
        desc="Personal or health-related data (emails, IDs, records) is returned where it should "
             "not be — an excessive-data-exposure / privacy risk, HIPAA-relevant for healthcare.",
        fix="Return only the fields a caller is authorized to see; filter server-side, never "
            "client-side. Mask/scope PII and audit access."),
    "info-disclosure": dict(
        title="Information Disclosure", severity="low", cwe="CWE-200",
        owasp="A05:2021 Security Misconfiguration",
        desc="The app leaks internal details (versions, stack traces, source, tokens) that aid an "
             "attacker in planning further attacks.",
        fix="Suppress verbose errors/banners, remove debug endpoints, and keep source/secrets out "
            "of responses."),
    "broken-auth": dict(
        # Missing-authorization / access-control bypass on protected data → High (see bola note).
        title="Broken Authentication (Missing Authorization Check)", severity="high",
        cwe="CWE-306", owasp="A01:2021 Broken Access Control / API2:2023",
        desc="An authenticated API endpoint returns real data when the bearer token is removed "
             "entirely — the server does not enforce authentication on that route. Anyone on the "
             "network can read the data unauthenticated; in healthcare this is direct PHI exposure.",
        fix="Enforce authentication server-side on EVERY non-public route (deny-by-default). Do not "
            "rely on the SPA to attach a token — the API must reject requests that lack a valid one."),
    "broken-token-validation": dict(
        title="Broken Token Validation", severity="high", cwe="CWE-347",
        owasp="A01:2021 Broken Access Control / API2:2023 Broken Authentication",
        desc="An endpoint accepts a structurally-valid but bogus/unsigned JWT and returns data — the "
             "server is not verifying the token's signature or expiry, so an attacker can forge a "
             "token and act as any user.",
        fix="Verify the JWT signature against the trusted key and reject expired tokens and "
            "alg=none/algorithm-confusion on every request before serving data."),
    "idor-suspect": dict(
        title="IDOR Suspect (Object-Level Authorization)", severity="high", cwe="CWE-639",
        owasp="API1:2023 BOLA",
        desc="Changing an object identifier in the request returned a different valid object. This "
             "may indicate broken object-level authorization (cross-tenant/cross-patient data "
             "access) and MUST be confirmed manually with a second account before reporting.",
        fix="Enforce per-object ownership checks server-side on every request; never authorize on "
            "authentication alone. Confirm whether the returned object belongs to another tenant."),
    "cleartext-credential-submission": dict(
        title="Cleartext Credential Submission", severity="high", cwe="CWE-319",
        owasp="A02:2021 Cryptographic Failures",
        desc="A login or credential form submits a password over cleartext HTTP (the page or the "
             "form's action is not HTTPS). Any observer on the network path can read the submitted "
             "username and password in transit.",
        fix="Serve the application and submit all credential forms exclusively over HTTPS; redirect "
            "HTTP to HTTPS and enforce HSTS so browsers never send credentials in the clear."),
    "reflected-input": dict(
        title="Reflected Input (XSS Precursor)", severity="low", cwe="CWE-79",
        owasp="A03:2021 Injection",
        desc="A value submitted to the application is reflected back unencoded in the response. This "
             "is not a confirmed cross-site scripting flaw, but it is the precondition for one — an "
             "input that reaches the response without output encoding warrants an XSS review.",
        fix="Context-aware output-encode all user input rendered into responses; add a strict "
            "Content-Security-Policy as defence in depth and confirm no reflection is script-executable."),
    "unauth-credential-exposure": dict(
        title="Unauthenticated Credential / Secret Exposure", severity="critical", cwe="CWE-522 / CWE-200",
        owasp="A01:2021 Broken Access Control / API3:2023 Broken Object Property Level Authorization",
        desc="An API endpoint returns credential or secret fields (password, token, secret, hash) in "
             "its response body to a caller with NO valid session. An unauthenticated attacker can "
             "read other users' secrets directly — often the entire user table with passwords — which "
             "is a complete pre-auth account-takeover primitive.",
        fix="Require authentication and object-level authorization on the endpoint; never serialize "
            "credential/secret fields into API responses; rotate any exposed secret immediately."),
    "excessive-data-exposure": dict(
        title="Unauthenticated API Data Exposure", severity="high", cwe="CWE-200 / CWE-359",
        owasp="API3:2023 Broken Object Property Level Authorization / A01:2021 Broken Access Control",
        desc="An API endpoint returns sensitive data — a bulk list of user/account records, or "
             "credential-shaped fields (password, token, secret) — to a caller with no valid "
             "session. This is excessive data exposure / missing object-level authorization: an "
             "unauthenticated attacker can harvest other users' data (and, when credential fields "
             "are present, their secrets) directly from the response body.",
        fix="Enforce authentication and per-object authorization on every data endpoint; never "
            "return credential or secret fields in API responses; return only the caller's own "
            "records and the minimum fields required."),
    "secret-disclosure": dict(
        title="Hardcoded Secret / Credential Disclosure", severity="high", cwe="CWE-798",
        owasp="A07:2021 Identification and Authentication Failures",
        desc="A secret — database connection string, API key, access token, or private key — is "
             "hardcoded in client-delivered JavaScript, where any user can read it. A live DB "
             "connection string or cloud key is often directly abusable.",
        fix="Remove secrets from client code; keep them server-side. Rotate any exposed credential "
            "immediately, scope keys to least privilege, and add secret-scanning to CI."),
    # Canonical secret category emitted by the secret scanners (trufflehog / gitleaks roster). Base
    # severity is High (a disclosed credential); severity_for() ELEVATES it to Critical when the
    # scanner independently VERIFIED the secret is live (e.g. trufflehog Verified=true), and caps an
    # unverified / low-entropy match lower. Without this entry the class fell through to "other"
    # (Info) — the real bug that buried a trufflehog-verified live Azure AI key as Information.
    "secret": dict(
        title="Verified Secret / Credential Disclosure", severity="high", cwe="CWE-798 / CWE-522",
        owasp="A07:2021 Identification and Authentication Failures",
        desc="A secret scanner recovered a credential — an API key, access token, connection string, "
             "or private key — from client-delivered content. When the scanner VERIFIED the secret "
             "against its live service (e.g. trufflehog Verified=true), it is a proven, directly "
             "abusable credential (e.g. a working cloud/AI API key) — a complete pre-compromise of "
             "whatever that credential grants.",
        fix="Remove the secret from client-delivered code and rotate it immediately; keep secrets "
            "server-side, scope them to least privilege, and add verified secret-scanning to CI."),
    # Unauthenticated token / SAS minting: an anonymous caller hits an endpoint that hands back a
    # live credential (Azure Storage SAS, bearer/JWT) with NO session. When proven (the engine's
    # probe got a usable token back, verified=true) this is a Critical pre-auth credential-issuance
    # primitive. Was absent from the VKB → fell through to "other" (Info); that buried a real
    # unauthenticated SAS-minting endpoint as Information.
    "unauthenticated-token-minting": dict(
        title="Unauthenticated Token / SAS Minting", severity="critical", cwe="CWE-306 / CWE-522",
        owasp="A01:2021 Broken Access Control / API2:2023 Broken Authentication",
        desc="An endpoint issues a live credential (an Azure Storage SAS token, or a bearer/JWT) to "
             "a caller with NO authentication. Any anonymous attacker can mint a usable token and "
             "then act with whatever access that token grants (e.g. read/write a storage account) — "
             "a direct, pre-auth credential-issuance primitive.",
        fix="Require authentication and authorization before issuing any token/SAS; scope issued "
            "tokens to the least privilege and shortest lifetime; never expose a mint endpoint "
            "anonymously, and rotate the backing storage/account keys."),
    "vulnerable-js-dependency": dict(
        title="Vulnerable JavaScript Dependency", severity="medium", cwe="CWE-1104 / CWE-937",
        owasp="A06:2021 Vulnerable and Outdated Components",
        desc="The app ships a JavaScript library with a version that has known published "
             "vulnerabilities (XSS, prototype pollution, ReDoS), reachable in the client.",
        fix="Upgrade the library to a patched release; track dependencies with SCA (retire.js / "
            "npm audit) and pin/patch known-vulnerable versions."),
    "tls-configuration": dict(
        title="TLS / Certificate Configuration", severity="medium", cwe="CWE-295 / CWE-326",
        owasp="A02:2021 Cryptographic Failures",
        desc="A TLS or certificate hygiene issue — an expired/invalid certificate or a deprecated "
             "protocol (TLS 1.0/1.1) still enabled — weakens transport security and fails modern "
             "compliance (PCI, HIPAA transmission security).",
        fix="Keep certificates valid and auto-renewed; disable TLS 1.0/1.1 and weak ciphers; require "
            "TLS 1.2+ with a strong cipher suite and HSTS."),
    # --- JWT attack suite (token integrity) ---
    "jwt-alg-none": dict(
        title="JWT Signature Bypass — alg:none Accepted", severity="critical", cwe="CWE-347",
        owasp="A02:2021 Cryptographic Failures / API2:2023 Broken Authentication",
        desc="The server accepted a token whose header declares no signature (alg:none) and returned "
             "authenticated data. An attacker can forge a token for ANY user or role — complete "
             "authentication bypass.",
        fix="Reject alg=none and any algorithm not on an explicit allow-list; verify the signature "
            "against the trusted key on every request before serving data."),
    "jwt-signature-strip": dict(
        title="JWT Signature Not Required", severity="critical", cwe="CWE-347",
        owasp="A02:2021 Cryptographic Failures / API2:2023",
        desc="The server accepted a token with its signature stripped or removed entirely — token "
             "integrity is not enforced, so any token can be forged.",
        fix="Require and verify a valid signature on every token; reject 2-segment/empty-signature tokens."),
    "jwt-signature-not-verified": dict(
        title="JWT Signature Not Verified", severity="critical", cwe="CWE-347",
        owasp="A02:2021 Cryptographic Failures / API2:2023",
        desc="A token with a valid structure but a corrupted signature was accepted — the server does "
             "not verify the signature, so forged tokens are trusted.",
        fix="Verify the JWT signature against the trusted key and reject any token that fails."),
    "jwt-weak-secret": dict(
        title="JWT Signed with a Weak/Default Secret", severity="critical", cwe="CWE-521 / CWE-347",
        owasp="A02:2021 Cryptographic Failures / A07:2021",
        desc="The HMAC signing secret is a weak/default value recovered offline. With the secret an "
             "attacker mints validly-signed tokens for any user or role — full authentication bypass "
             "and privilege escalation.",
        fix="Rotate to a long, random, high-entropy signing secret stored in a secret manager; "
            "consider asymmetric (RS256/ES256) signing so the signing key never reaches clients."),
    "jwt-kid-injection": dict(
        title="JWT kid Header Injection", severity="high", cwe="CWE-91 / CWE-347",
        owasp="A03:2021 Injection / API2:2023",
        desc="The token's kid (key id) header is attacker-influenceable (path traversal / SQLi), which "
             "can coerce the server into signing/verifying with an attacker-chosen key.",
        fix="Treat kid as untrusted input: validate against an allow-list of key ids; never use it in "
            "a file path or SQL query."),
    "jwt-key-header": dict(
        title="JWT Embeds a Key Reference (jku/x5u/jwk)", severity="medium", cwe="CWE-347",
        owasp="A02:2021 Cryptographic Failures",
        desc="The token header carries a key-reference parameter (jku/x5u/x5c/jwk). If the server "
             "fetches or trusts it, an attacker can supply their own key (key confusion / SSRF).",
        fix="Ignore embedded key references; verify only against pre-configured trusted keys."),
    # --- CORS ---
    "cors-credentialed-reflection": dict(
        title="Exploitable CORS — Reflected Origin with Credentials", severity="high",
        cwe="CWE-942", owasp="A05:2021 Security Misconfiguration",
        desc="The server reflects an arbitrary Origin AND allows credentials, so any attacker-"
             "controlled website can make authenticated cross-origin requests and read the victim's "
             "responses — a genuinely exploitable misconfiguration, not a benign header.",
        fix="Never reflect the Origin with Access-Control-Allow-Credentials:true. Allow only an "
            "explicit trusted-origin allow-list; disallow credentials for wildcarded responses."),
    "cors-origin-reflection": dict(
        title="CORS Reflects Arbitrary Origin", severity="medium", cwe="CWE-942",
        owasp="A05:2021 Security Misconfiguration",
        desc="The server reflects an arbitrary request Origin without credentials — cross-origin reads "
             "of non-credentialed responses are possible.",
        fix="Restrict Access-Control-Allow-Origin to an explicit trusted allow-list."),
    "cors-null-origin": dict(
        title="CORS Allows the 'null' Origin", severity="medium", cwe="CWE-942",
        owasp="A05:2021 Security Misconfiguration",
        desc="The server allows the 'null' Origin (sandboxed iframes, redirects, local files), which "
             "attacker contexts can present to make cross-origin reads.",
        fix="Never allow-list the 'null' origin; use an explicit trusted-origin allow-list."),
    # --- verb/method BFLA ---
    "broken-access-control": dict(
        title="Broken Access Control (Verb/Method Tampering)", severity="high", cwe="CWE-285 / CWE-650",
        owasp="A01:2021 Broken Access Control / API5:2023 BFLA",
        desc="Authorization is enforced inconsistently across HTTP methods — an endpoint rejects one "
             "method unauthenticated but accepts another (HEAD/case-variant/alternate verb), allowing "
             "the access control to be bypassed by changing the method.",
        fix="Apply authorization uniformly to ALL methods (deny-by-default); do not gate on an exact "
            "verb string. Return 405 for unsupported methods and 401/403 consistently."),
    "broken-object-level-authorization": dict(
        # Confirmed cross-account authorization bypass on protected data → High (see bola note).
        title="Broken Object-Level Authorization (Cross-Account BOLA/IDOR)", severity="high",
        cwe="CWE-639", owasp="API1:2023 BOLA / A01:2021",
        desc="A second authenticated account retrieved the first account's object at the same endpoint "
             "— one user can read another user's data. Confirmed with two accounts (not a suspicion). "
             "In healthcare this is direct cross-patient PHI access.",
        fix="Enforce per-object ownership checks server-side on every request; authorize on the "
            "resource owner, never on authentication alone."),
    # --- websocket / realtime ---
    "host-header-injection": dict(
        title="Host Header Injection", severity="medium", cwe="CWE-644 / CWE-20",
        owasp="A03:2021 Injection / A05:2021 Security Misconfiguration",
        desc="A poisoned Host / X-Forwarded-Host request header is reflected in a redirect, cookie, or "
             "response body. Depending on how the app uses the host value this enables password-reset-"
             "link poisoning, web-cache poisoning, or routing-based SSRF.",
        fix="Never build absolute URLs or reset links from the request Host header; use a configured "
            "canonical hostname and validate Host against an allow-list at the edge."),
    "websocket-hub-exposed": dict(
        title="Realtime/WebSocket Hub Exposed", severity="info", cwe="CWE-16",
        owasp="A05:2021 Security Misconfiguration",
        desc="A SignalR/WebSocket hub is reachable. Recorded for completeness; the live socket may "
             "warrant manual message-flow review.",
        fix="Ensure the realtime channel enforces the same authentication/authorization as the HTTP "
            "API and validates every inbound message."),
    "cors-misconfiguration": dict(
        title="CORS Misconfiguration", severity="medium", cwe="CWE-942",
        owasp="A05:2021 Security Misconfiguration",
        desc="The application returns a permissive Cross-Origin Resource Sharing (CORS) policy — for "
             "example reflecting the request Origin back in Access-Control-Allow-Origin, allowing a "
             "wildcard, or pairing a permissive/ reflected origin with Access-Control-Allow-"
             "Credentials: true. A permissive CORS policy can let an attacker-controlled origin read "
             "authenticated responses out of a victim's browser.",
        fix="Serve a strict CORS policy: allow only an explicit allow-list of trusted origins, never "
            "reflect an arbitrary Origin header, and never combine Access-Control-Allow-Credentials: "
            "true with a wildcard or a reflected origin. Default to no CORS on sensitive endpoints."),
    "dom-data-manipulation": dict(
        title="DOM Data Manipulation", severity="info", cwe="—", owasp="—",
        desc="d4st's client-side (DOM) analysis flagged rendered content matching a data-manipulation "
             "signature: data handled, stored or rendered in the browser DOM that may be readable or "
             "modifiable on the client. Recorded as an informational client-side observation for "
             "manual review — it is not an exploited server-side vulnerability.",
        fix="Treat all DOM-sourced data as untrusted: validate and encode any client-controlled value "
            "before it reaches a DOM sink, keep sensitive data out of the client where practical, and "
            "enforce server-side authorization for every action the client can initiate."),
    "other": dict(
        title="Other Finding", severity="info", cwe="—", owasp="—",
        desc="A finding reported by a scanner that does not map to a standard category.",
        fix="Review the evidence and triage."),
}

# R1 — classifications (CWE/CAPEC chain) and authoritative references per category.
_CLASSES: dict[str, list] = {
    "sql-injection": ["CWE-89: SQL Injection", "CWE-564: SQL Injection: Hibernate",
                      "CWE-943: Improper Neutralization in Data Query Logic", "CAPEC-66: SQL Injection"],
    "command-injection": ["CWE-78: OS Command Injection", "CWE-77: Command Injection",
                          "CAPEC-88: OS Command Injection"],
    "file-inclusion": ["CWE-98: PHP Remote File Inclusion", "CWE-22: Path Traversal",
                       "CWE-73: External Control of File Name or Path", "CAPEC-126: Path Traversal"],
    "rfi": ["CWE-98: PHP Remote File Inclusion", "CWE-918: Server-Side Request Forgery",
            "CAPEC-664: SSRF"],
    "ssrf": ["CWE-918: Server-Side Request Forgery", "CAPEC-664: Server Side Request Forgery"],
    "xss": ["CWE-79: Cross-site Scripting", "CWE-80: Basic XSS", "CWE-116: Improper Encoding/Escaping",
            "CAPEC-591: Reflected XSS", "CAPEC-592: Stored XSS"],
    "open-redirect": ["CWE-601: URL Redirection to Untrusted Site", "CAPEC-194: Fake the Source of Data"],
    "csrf": ["CWE-352: Cross-Site Request Forgery", "CAPEC-62: Cross Site Request Forgery"],
    "web-cache-poisoning": ["CWE-349: Acceptance of Extraneous Untrusted Data With Trusted Data",
                            "CWE-444: HTTP Request/Response Smuggling", "CAPEC-141: Cache Poisoning"],
    "xxe": ["CWE-611: Improper Restriction of XML External Entity Reference",
            "CWE-827: Improper Control of Document Type Definition", "CAPEC-221: XXE"],
    "nosql-injection": ["CWE-943: Improper Neutralization of Special Elements in Data Query Logic",
                        "CWE-89: SQL Injection (family)", "CAPEC-676: NoSQL Injection"],
    "ldap-injection": ["CWE-90: LDAP Injection", "CAPEC-136: LDAP Injection"],
    "parameter-pollution": ["CWE-235: Improper Handling of Extra Parameters", "CAPEC-460: HTTP Parameter Pollution"],
    "xpath": ["CWE-643: Improper Neutralization of Data within XPath Expressions",
             "CWE-91: XML Injection", "CAPEC-83: XPath Injection"],
    "weak-session": ["CWE-598: Use of GET Request with Sensitive Query Strings",
                     "CWE-384: Session Fixation", "CWE-522: Insufficiently Protected Credentials",
                     "CAPEC-593: Session Hijacking"],
    "bola": ["CWE-639: Authorization Bypass Through User-Controlled Key", "CWE-284: Improper Access Control",
             "CAPEC-180: Exploiting Incorrectly Configured Access Control"],
    "mass-assignment": ["CWE-915: Improperly Controlled Modification of Dynamically-Determined Attributes",
                        "CWE-269: Improper Privilege Management"],
    "api-contract": ["CWE-20: Improper Input Validation", "CWE-345: Insufficient Verification of Data"],
    "api-fuzz": ["CWE-20: Improper Input Validation"],
    "auth": ["CWE-347: Improper Verification of Cryptographic Signature", "CWE-287: Improper Authentication",
             "CAPEC-593: Session Hijacking"],
    "misconfiguration": ["CWE-16: Configuration", "CWE-693: Protection Mechanism Failure",
                         "CWE-1021: Improper Restriction of Rendered UI Layers"],
    "pii-disclosure": ["CWE-200: Exposure of Sensitive Information", "CWE-359: Exposure of Private Personal Information"],
    "info-disclosure": ["CWE-200: Exposure of Sensitive Information", "CWE-209: Generation of Error Message with Sensitive Information"],
    "cors-misconfiguration": ["CWE-942: Permissive Cross-domain Policy with Untrusted Domains",
                              "CWE-346: Origin Validation Error"],
    "dom-data-manipulation": [],
    "other": [],
}
_REFS: dict[str, list] = {
    "sql-injection": [("OWASP: SQL Injection", "https://owasp.org/www-community/attacks/SQL_Injection"),
                      ("PortSwigger: SQL injection", "https://portswigger.net/web-security/sql-injection"),
                      ("OWASP Cheat Sheet: SQLi Prevention", "https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html")],
    "command-injection": [("OWASP: Command Injection", "https://owasp.org/www-community/attacks/Command_Injection"),
                          ("PortSwigger: OS command injection", "https://portswigger.net/web-security/os-command-injection")],
    "file-inclusion": [("OWASP: Path Traversal", "https://owasp.org/www-community/attacks/Path_Traversal"),
                       ("PortSwigger: File path traversal", "https://portswigger.net/web-security/file-path-traversal")],
    "rfi": [("OWASP: SSRF", "https://owasp.org/www-community/attacks/Server_Side_Request_Forgery"),
            ("PortSwigger: SSRF", "https://portswigger.net/web-security/ssrf")],
    "ssrf": [("OWASP: SSRF", "https://owasp.org/www-community/attacks/Server_Side_Request_Forgery"),
             ("PortSwigger: SSRF", "https://portswigger.net/web-security/ssrf"),
             ("OWASP Cheat Sheet: SSRF Prevention", "https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html")],
    "xss": [("OWASP: Cross Site Scripting", "https://owasp.org/www-community/attacks/xss/"),
            ("PortSwigger: Cross-site scripting", "https://portswigger.net/web-security/cross-site-scripting"),
            ("OWASP Cheat Sheet: XSS Prevention", "https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html")],
    "open-redirect": [("OWASP: Unvalidated Redirects", "https://cheatsheetseries.owasp.org/cheatsheets/Unvalidated_Redirects_and_Forwards_Cheat_Sheet.html"),
                      ("PortSwigger: DOM-based open redirection", "https://portswigger.net/web-security/dom-based/open-redirection")],
    "csrf": [("OWASP: CSRF", "https://owasp.org/www-community/attacks/csrf"),
             ("OWASP Cheat Sheet: CSRF Prevention", "https://cheatsheetseries.owasp.org/cheatsheets/Cross-Site_Request_Forgery_Prevention_Cheat_Sheet.html")],
    "web-cache-poisoning": [("PortSwigger: Web cache poisoning", "https://portswigger.net/web-security/web-cache-poisoning"),
                            ("OWASP: Cache Poisoning", "https://owasp.org/www-community/attacks/Cache_Poisoning")],
    "xxe": [("OWASP: XXE", "https://owasp.org/www-community/vulnerabilities/XML_External_Entity_(XXE)_Processing"),
            ("OWASP Cheat Sheet: XXE Prevention", "https://cheatsheetseries.owasp.org/cheatsheets/XML_External_Entity_Prevention_Cheat_Sheet.html")],
    "nosql-injection": [("OWASP: NoSQL Injection", "https://owasp.org/www-community/Injection_Flaws"),
                        ("PortSwigger: NoSQL injection", "https://portswigger.net/web-security/nosql-injection")],
    "ldap-injection": [("OWASP: LDAP Injection", "https://owasp.org/www-community/attacks/LDAP_Injection"),
                       ("OWASP Cheat Sheet: LDAP Injection Prevention", "https://cheatsheetseries.owasp.org/cheatsheets/LDAP_Injection_Prevention_Cheat_Sheet.html")],
    "parameter-pollution": [("OWASP: HTTP Parameter Pollution", "https://owasp.org/www-community/attacks/HTTP_Parameter_Pollution"),
                            ("OWASP Testing Guide: HPP", "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/07-Input_Validation_Testing/04-Testing_for_HTTP_Parameter_Pollution")],
    "xpath": [("OWASP: XPath Injection", "https://owasp.org/www-community/attacks/XPATH_Injection"),
             ("PortSwigger: XPath injection", "https://portswigger.net/kb/issues/00100600_xpath-injection")],
    "weak-session": [("OWASP: Session Management Cheat Sheet", "https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html"),
                     ("PortSwigger: Session hijacking", "https://portswigger.net/web-security/authentication")],
    "bola": [("OWASP API Top 10: BOLA", "https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/"),
             ("PortSwigger: IDOR", "https://portswigger.net/web-security/access-control/idor")],
    "mass-assignment": [("OWASP API Top 10: BOPLA", "https://owasp.org/API-Security/editions/2023/en/0xa3-broken-object-property-level-authorization/"),
                        ("OWASP Cheat Sheet: Mass Assignment", "https://cheatsheetseries.owasp.org/cheatsheets/Mass_Assignment_Cheat_Sheet.html")],
    "api-contract": [("OWASP API Top 10 (2023)", "https://owasp.org/API-Security/editions/2023/en/0x11-t10/")],
    "api-fuzz": [("OWASP API Top 10 (2023)", "https://owasp.org/API-Security/editions/2023/en/0x11-t10/")],
    "auth": [("OWASP API Top 10: Broken Authentication", "https://owasp.org/API-Security/editions/2023/en/0xa2-broken-authentication/"),
             ("PortSwigger: JWT attacks", "https://portswigger.net/web-security/jwt")],
    "misconfiguration": [("OWASP: Security Misconfiguration", "https://owasp.org/Top10/A05_2021-Security_Misconfiguration/"),
                         ("OWASP Secure Headers Project", "https://owasp.org/www-project-secure-headers/")],
    "pii-disclosure": [("OWASP: Sensitive Data Exposure", "https://owasp.org/Top10/A02_2021-Cryptographic_Failures/"),
                       ("HHS: HIPAA Security Rule", "https://www.hhs.gov/hipaa/for-professionals/security/index.html")],
    "info-disclosure": [("OWASP: Information exposure", "https://owasp.org/www-community/Improper_Error_Handling"),
                        ("PortSwigger: Information disclosure", "https://portswigger.net/web-security/information-disclosure")],
    "cors-misconfiguration": [("PortSwigger: CORS", "https://portswigger.net/web-security/cors"),
                              ("OWASP: CORS OriginHeaderScrutiny", "https://owasp.org/www-community/attacks/CORS_OriginHeaderScrutiny")],
    "dom-data-manipulation": [("OWASP WSTG: Client-side testing", "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/11-Client-side_Testing/")],
    "other": [],
}

SEV_ORDER = ["critical", "high", "medium", "low", "info"]
SEV_RANK = {s: i for i, s in enumerate(SEV_ORDER)}


_SLUG_ACRONYMS = {"dom", "cors", "tls", "ssl", "pii", "api", "http", "https", "url", "uri",
                  "ssrf", "xss", "csrf", "idor", "xxe", "sql", "jwt", "waf", "mac", "ip",
                  "hsts", "csp", "csv", "html", "dns", "smtp", "rce", "lfi", "rfi", "ldap"}


def _prettify_slug(cat: str) -> str:
    """Turn an unmapped scanner slug (e.g. ``dom-data-manipulation``) into a
    readable title (``DOM Data Manipulation``) so a category d4st recognises but
    the KB has no curated entry for never renders as the generic "Other Finding"."""
    words = [w for w in re.split(r"[-_\s]+", (cat or "").strip()) if w]
    if not words:
        return VULN_META["other"]["title"]
    return " ".join(w.upper() if w.lower() in _SLUG_ACRONYMS else w.capitalize()
                    for w in words)


def _meta_for(cat: str) -> dict:
    base = VULN_META.get(cat)
    if base is None:
        # Unmapped slug: keep the generic bucket's description/fix but derive a
        # readable title from the slug itself. Only the literal 'other' catch-all
        # keeps the "Other Finding" title.
        base = dict(VULN_META["other"])
        if cat and cat != "other":
            base["title"] = _prettify_slug(cat)
    return {**base, "classes": _CLASSES.get(cat, []), "refs": _REFS.get(cat, [])}


# ── deterministic severity resolution (verified/confidence-aware) ───────────────────────────────
# The VKB above gives each CATEGORY a base severity. For a few high-impact classes that is not
# enough on its own: whether a disclosed secret or a minted token is a Critical depends on whether
# the engine actually CONFIRMED it (a verified live credential) versus merely flagged a lead. This
# resolver lets the finding's own `verified` flag and `confidence` modulate the category base, so
# d4st's DEFAULT report (no AI/review layer) rates confirmed criticals at their true tier AT
# DETECTION while NOT inflating unverified candidates. It is a pure rules table — no AI, no network,
# fully deterministic — and callers use it in place of the raw category severity.

# Disclosed credential/secret classes: a VERIFIED live key is Critical; a firm static match is
# High; a tentative / low-entropy lead is capped at Medium.
_SECRET_CATS = {"secret", "secret-disclosure"}
# Unauthenticated token / SAS minting: a proven anonymous mint is Critical; an unproven hint is High.
_TOKEN_MINT_CATS = {"unauthenticated-token-minting"}
# Confidence strings the engine emits for a firm/strong detection (certain > firm > tentative).
_STRONG_CONF = {"certain", "firm", "high"}


def severity_for(f: dict) -> str:
    """Resolve a single finding's severity deterministically.

    An explicit stored severity on the finding (``severity`` / ``store_severity``) is
    AUTHORITATIVE and wins outright: when a finding carries the engagement's normalized,
    adjudicated store severity, that is the canonical tier used across the deliverable and
    must drive the report rather than the category-based heuristic below. Only when no stored
    severity is present does this fall back to the VKB base modulated by ``verified`` /
    ``confidence`` (the stock d4st deterministic resolver).

    Returns a severity string from SEV_ORDER. Never raises; unknown categories fall back to
    the VKB "other" base.
    """
    override = f.get("severity") or f.get("store_severity")
    if override:
        ov = str(override).strip().lower().replace("informational", "info")
        if ov in SEV_RANK:
            return ov
    cat = f.get("category", "other")
    base = _meta_for(cat)["severity"]
    verified = f.get("verified")
    conf = str(f.get("confidence") or "").strip().lower()

    # 1) Disclosed secret / credential. trufflehog Verified=true (verified is True) means the key
    #    was validated against its live service → Critical. A firm/certain static match (e.g. an
    #    Azure/AWS/Google key regex hit in client JS) is a real exposure but unproven-live → High.
    #    Anything weaker is a tentative / low-entropy lead → Medium (never inflated).
    if cat in _SECRET_CATS:
        if verified is True:
            return "critical"
        if conf in _STRONG_CONF:
            return "high"
        return "medium"

    # 2) Unauthenticated token / SAS minting. A proven mint (the probe got a live token back,
    #    verified is True) is Critical; an endpoint we only suspect mints (verified is False/None)
    #    is still a High lead. (verified is False findings are dropped from the report upstream.)
    if cat in _TOKEN_MINT_CATS:
        return "high" if verified is False else "critical"

    return base


def _group_severity(items: list[dict]) -> str:
    """Worst (most severe) resolved severity across a category group — used for the group's row in
    the index and for ordering, so a group inherits the tier of its highest finding."""
    if not items:
        return "info"
    return min((severity_for(f) for f in items), key=lambda s: SEV_RANK.get(s, 9))


# ── Manual-verification playbooks ───────────────────────────────────────────────
# For findings d4st did NOT independently verify, the report says plainly "we found the
# indicator — here is how to confirm it by hand" rather than implying certainty. Steps are
# kept non-destructive on purpose (clients include production + healthcare systems).
_GENERIC_VERIFY = [
    "Reproduce the exact request above (same parameter + payload) and compare it against a benign "
    "baseline value, to confirm the behaviour is caused by the payload and not by a WAF, cache, "
    "redirect, or generic error page.",
    "Confirm the effect is real and repeatable (run it two or three times) and that the target and "
    "parameter are in scope.",
    "Rule out the common false-positive causes for this issue class before reporting it as a vulnerability.",
]
_INJ_VERIFY = [
    "Re-send the request with the flagged parameter at a normal/baseline value and record the response (status, length, timing).",
    "Send a payload pair that should differ if injectable (a logically-true vs logically-false condition, or a metacharacter vs its encoded form) and compare the two responses.",
    "If there is no visible difference, test an out-of-band or time-based variant and confirm the target reacts (an OOB callback, or a response delayed by the injected interval), repeatably.",
    "Confirm the difference is caused by the payload, not a WAF/cache/error page. Keep payloads non-destructive — no stacked queries, writes, or deletes against a live system.",
]
_VERIFY_STEPS: dict[str, list[str]] = {
    "sql-injection": _INJ_VERIFY, "command-injection": _INJ_VERIFY, "nosql-injection": _INJ_VERIFY,
    "ldap-injection": _INJ_VERIFY, "xpath": _INJ_VERIFY, "parameter-pollution": _INJ_VERIFY,
    "xss": [
        "Open the flagged URL/parameter in a real browser with a unique, harmless marker (e.g. `d4st<svg/onload=console.log(1)>`).",
        "View source and confirm the marker lands UN-encoded in an executable context (HTML body, an attribute, or a JS/DOM sink) — not HTML-entity-escaped.",
        "Confirm it actually executes (the console/alert fires), not merely that it appears in the response.",
        "Record whether it is reflected or stored and the injection context. Use harmless payloads only; never target real users or deface.",
    ],
    "reflected-input": [
        "Confirm the input is reflected into the response unmodified (view source; check it is not entity-encoded).",
        "Determine the reflection context (HTML / attribute / JS / URL) and whether a payload could break out of it to execute script.",
        "If it cannot execute script, label this as input reflection / defence-in-depth, not XSS.",
    ],
    "ssrf": [
        "Point the flagged parameter at a controlled out-of-band listener (interactsh/Collaborator) and confirm an inbound request arrives from the target.",
        "If authorized and in scope, test reachability of internal targets (e.g. cloud metadata 169.254.169.254, internal hostnames) and compare reachable vs unreachable responses/timing.",
        "Confirm the server — not your browser — makes the request. Avoid hitting sensitive internal services.",
    ],
    "open-redirect": [
        "Set the redirect parameter to an external domain you control and confirm the response (a 3xx Location, or a JS/meta redirect) sends the browser off-site.",
        "If the obvious case is blocked, test common bypasses (`//evil.tld`, `https:evil.tld`, `/\\/evil.tld`, whitelisted-host tricks).",
        "Confirm the redirect target is attacker-controllable and not limited to a server-side allow-list.",
    ],
    "file-inclusion": [
        "Request a known-safe, non-sensitive file through the parameter (a readable local path, or a short traversal to one) and confirm its contents appear in the response.",
        "Vary the depth/encoding to confirm it is traversal, not a fixed include.",
        "Keep strictly to read-only, non-sensitive files; do not attempt log-poisoning/RCE on a live host without explicit authorization.",
    ],
    "rfi": [
        "Point the parameter at a URL you control and confirm the server fetches it (an out-of-band callback).",
        "Confirm remote content is included/executed rather than merely fetched. Host only benign content.",
    ],
    "xxe": [
        "Resubmit the XML with an external entity pointing at a controlled OOB listener; an inbound request proves the parser resolved it.",
        "If reachable, test a local-file entity against a readable, non-sensitive file.",
        "Avoid DoS payloads (e.g. billion-laughs) against live systems.",
    ],
    "bola": [
        "Using TWO separate accounts, authenticate as account A and request an object identifier that belongs to account B.",
        "Confirm A receives B's data (not a 403/404/empty). This REQUIRES a second account — never infer it from a single session.",
        "Capture both requests/responses as proof of cross-user/cross-tenant access.",
    ],
    "idor-suspect": [
        "Repeat the request as a different, lower-privileged user (or with no auth) against another user's object ID.",
        "Confirm the response returns data the second identity should not see. A single-session observation is NOT sufficient.",
    ],
    "mass-assignment": [
        "Add the sensitive/privileged field (e.g. role, is_admin, owner_id) to the request body and confirm the server accepts it.",
        "Re-read the object to confirm the field actually changed; a 200 response alone is not proof.",
    ],
    "secret-disclosure": [
        "Extract the token/key and identify its type (API key, cloud credential, JWT, etc.).",
        "Determine whether it is LIVE and grants access — many client-side keys are public, scoped, or domain-locked and benign by design.",
        "Only report it if it grants meaningful access, and state the scope/impact you confirmed.",
    ],
    "unauth-credential-exposure": [
        "Confirm the credential/secret is returned to an UNAUTHENTICATED request (re-fetch with no session).",
        "Validate whether it is actually usable (test an authenticated action) before rating impact.",
    ],
    "excessive-data-exposure": [
        "Confirm the endpoint returns more fields/records than the role/UI should expose, to an unauthenticated or lower-privileged caller.",
        "Check whether any returned fields are sensitive (PII/PHI, secrets) before rating severity.",
    ],
    "vulnerable-js-dependency": [
        "Confirm the library AND its exact version from the served file (not a stale version string in a comment).",
        "Confirm the specific vulnerable feature/code path is actually used by the application.",
        "Confirm the CVE is reachable in this deployment, not merely present on disk.",
    ],
    "cors-credentialed-reflection": [
        "Send a cross-origin request with a test Origin and credentials; confirm the response reflects that Origin in Access-Control-Allow-Origin AND sets Access-Control-Allow-Credentials: true.",
        "Confirm a sensitive, authenticated endpoint is actually readable cross-origin this way.",
    ],
    "web-cache-poisoning": [
        "Send the unkeyed input (e.g. X-Forwarded-Host) and confirm it is reflected into a cacheable response.",
        "Confirm the poisoned response is then served to a separate, clean request for the same URL (i.e. it was cached).",
        "Test on a low-impact path first — cache poisoning affects every user of that URL.",
    ],
    "csrf": [
        "Build a minimal cross-site request that performs the state-changing action and confirm it succeeds with the victim's session and no anti-CSRF token / SameSite protection.",
        "Confirm the action has a real security effect before reporting.",
    ],
}


def _verify_block(cat: str) -> str:
    """'How to verify manually' box, shown for findings d4st did not independently confirm."""
    steps = _VERIFY_STEPS.get(cat, _GENERIC_VERIFY)
    items = "".join(f"<li>{_esc(s)}</li>" for s in steps)
    return ("<div class='block verifyhow'><div class='h'>How to verify manually</div>"
            "<div class='prose'>d4st flagged this from an indicator but did <b>not</b> independently "
            "confirm it. Treat it as a lead and confirm it by hand before reporting it as a vulnerability:</div>"
            f"<ol class='verifysteps'>{items}</ol></div>")


def _sev_donut(counts: dict, total: int) -> str:
    """conic-gradient stops for a findings donut proportioned by the severity mix.
    No grade/verdict — the ring just shows the shape of what was found."""
    colors = {"critical": "var(--crit)", "high": "var(--high)", "medium": "var(--med)",
              "low": "var(--low)", "info": "var(--info)"}
    if total <= 0:
        return "var(--line2) 0 360deg"
    stops, acc = [], 0.0
    for s in SEV_ORDER:
        n = counts.get(s, 0)
        if not n:
            continue
        start = acc / total * 360
        acc += n
        end = acc / total * 360
        stops.append(f"{colors[s]} {start:.2f}deg {end:.2f}deg")
    return ", ".join(stops) or "var(--line2) 0 360deg"


def _headline(counts: dict) -> str:
    """One neutral, factual summary line — a count breakdown, not a judgement."""
    parts = [f"{counts.get(s, 0)} {s}" for s in SEV_ORDER if counts.get(s, 0)]
    return ", ".join(parts) if parts else "no findings for the classes tested"


def _esc(s) -> str:
    return _html.escape(str(s if s is not None else ""))


def _dedash(s: str) -> str:
    """Replace em / en / horizontal-bar dashes with a plain hyphen in PROSE (a spaced ' — '
    becomes ' - '). Keeps the report from reading machine-written."""
    return s.replace("—", "-").replace("–", "-").replace("―", "-")


def _dedash_prose(html: str) -> str:
    """De-dash the report's narrative, but leave <pre> blocks (captured request/response evidence,
    payloads, curl repros) byte-for-byte intact — evidence is data, not prose."""
    import re
    out, i = [], 0
    for m in re.finditer(r"<pre\b[^>]*>.*?</pre>", html, re.S):
        out.append(_dedash(html[i:m.start()]))
        out.append(m.group(0))            # evidence body — untouched
        i = m.end()
    out.append(_dedash(html[i:]))
    return "".join(out)


# ---- theme: modern, editorial, print-first client deliverable ----
_CSS = r"""
:root{
  --ink:#15171e; --ink2:#565e6e; --ink3:#8b93a3; --ink4:#aab1bf;
  --paper:#ffffff; --wash:#f7f8fa; --wash2:#edeff3; --hair:#e5e8ee; --hair-soft:#eef1f5;
  --accent:#5b5bd6; --accent2:#8785f0; --accent-ink:#4340bd; --accent-wash:#eeeffe;
  --crit:#e5484d; --high:#ef6817; --med:#d99408; --low:#3e63dd; --info:#8b8d98;
  --crit-wash:#fdecec; --high-wash:#fcefe6; --med-wash:#faf3df; --low-wash:#ecf0fe; --info-wash:#f1f2f4;
  --code-bg:#0d1117; --code-ink:#c9d1d9; --code-line:#1c2230;
  --sans:-apple-system,BlinkMacSystemFont,"Segoe UI",Inter,Roboto,Helvetica,Arial,sans-serif;
  --mono:"SF Mono","JetBrains Mono",ui-monospace,"Cascadia Code",Menlo,Consolas,monospace;
}
*{box-sizing:border-box}
html,body{margin:0;background:var(--wash2);color:var(--ink);
  font-family:var(--sans);font-size:14px;line-height:1.65;-webkit-font-smoothing:antialiased;
  text-rendering:optimizeLegibility;font-feature-settings:"kern","liga","cv11"}
a{color:var(--accent);text-decoration:none}a:hover{text-decoration:underline}
.report{max-width:900px;margin:0 auto;background:var(--paper);
  box-shadow:0 0 0 1px rgba(20,30,60,.05),0 20px 60px -24px rgba(20,30,60,.22)}
.pad{padding:56px 68px}
h1,h2,h3{color:var(--ink);font-weight:750;letter-spacing:-.021em;text-wrap:balance;margin:0}
h2{font-size:27px;line-height:1.12}
h3{font-size:17px;letter-spacing:-.015em;margin:30px 0 2px}
p{margin:0 0 12px}
.muted{color:var(--ink3)}
.mono{font-family:var(--mono)}

/* section eyebrow with running number */
.section{position:relative}
.eyebrow{display:flex;align-items:center;gap:12px;font-size:11px;letter-spacing:.16em;text-transform:uppercase;
  font-weight:700;color:var(--accent);margin-bottom:16px}
.eyebrow .num{font-variant-numeric:tabular-nums;color:var(--ink4);font-weight:800}
.eyebrow .rule{flex:1;height:1px;background:linear-gradient(90deg,var(--hair),transparent)}
.lead{font-size:17px;line-height:1.55;color:var(--ink2);margin:16px 0 30px;max-width:60ch;font-weight:420}
.lead b{color:var(--ink);font-weight:650}

/* ---- cover ---- */
.cover{position:relative;overflow:hidden;color:#e9ecf4;padding:76px 68px 60px;min-height:1000px;
  display:flex;flex-direction:column;
  background:
    radial-gradient(680px 420px at 82% 6%, #5b5bd63d, transparent 60%),
    radial-gradient(560px 380px at 8% 96%, #e5484d24, transparent 62%),
    linear-gradient(158deg,#111420 0%,#151a2b 46%,#10131f 100%)}
.cover::before{content:"";position:absolute;left:0;top:0;bottom:0;width:6px;pointer-events:none;
  background:linear-gradient(180deg,var(--accent),var(--accent2))}
.cover>*{position:relative}
.cover .brand{display:flex;align-items:center;gap:12px;font-weight:800;letter-spacing:.30em;text-transform:uppercase;font-size:12px;color:#aab4d6}
.cover .brand .logo{max-height:40px;max-width:160px}
.cover .brand .bd{width:8px;height:8px;border-radius:50%;background:var(--accent2);box-shadow:0 0 14px var(--accent2)}
.cover .spacer{flex:1}
.cover .kicker{font-size:12px;letter-spacing:.22em;text-transform:uppercase;color:var(--accent2);font-weight:700;margin-bottom:20px}
.cover h1{color:#fff;font-size:52px;line-height:1.04;font-weight:800;letter-spacing:-.03em;margin:0 0 20px;max-width:15em}
.cover .client{font-size:19px;color:#c3cbe4;font-weight:500;margin-bottom:44px}
.cover .sevstrip{display:flex;flex-wrap:wrap;gap:9px;margin-bottom:40px}
.sevchip{display:inline-flex;align-items:center;gap:8px;font-size:12.5px;font-weight:650;color:#e9ecf4;
  background:#ffffff0f;border:1px solid #ffffff1f;border-radius:999px;padding:6px 14px 6px 11px}
.sevchip .dot{width:9px;height:9px;border-radius:50%}
.sevchip .n{font-weight:800;font-variant-numeric:tabular-nums}
.sd-crit{background:var(--crit)}.sd-high{background:var(--high)}.sd-med{background:var(--med)}.sd-low{background:var(--low)}.sd-info{background:var(--info)}
.cover .meta{display:grid;grid-template-columns:auto 1fr;gap:0;max-width:600px;border-top:1px solid #ffffff1a}
.cover .meta .k,.cover .meta .v{padding:11px 0;border-bottom:1px solid #ffffff12;font-size:13.5px}
.cover .meta .k{color:#8b95bb;font-weight:600;padding-right:28px}
.cover .meta .v{color:#dfe4f2}
.cover .confid{margin-top:30px;font-size:11.5px;line-height:1.55;color:#98a1c2;max-width:600px;
  padding-left:14px;border-left:2px solid var(--accent)}
.cover .foot{margin-top:22px;font-size:11px;color:#727ba0}

/* ---- executive summary ---- */
.riskrow{display:grid;grid-template-columns:auto auto 1fr;gap:34px;align-items:center;
  padding:26px 30px;border:1px solid var(--hair);border-radius:16px;background:var(--wash);margin:6px 0 8px}
.bignum{text-align:center}
.bignum .n{font-size:52px;font-weight:800;letter-spacing:-.03em;line-height:1;color:var(--ink)}
.bignum.attn .n{color:var(--crit)}
.bignum .l{font-size:11px;letter-spacing:.05em;color:var(--ink3);margin-top:8px;text-transform:uppercase;font-weight:600}
.bignum .divider{width:1px;align-self:stretch;background:var(--hair)}
.riskbarwrap{min-width:0}
.riskbar{display:flex;height:26px;border-radius:8px;overflow:hidden;background:var(--wash2);box-shadow:inset 0 0 0 1px var(--hair)}
.riskbar .seg{display:flex;align-items:center;justify-content:center;color:#fff;font-size:11.5px;font-weight:800;min-width:26px}
.riskbar .seg.s-crit{background:var(--crit)}.riskbar .seg.s-high{background:var(--high)}
.riskbar .seg.s-med{background:var(--med)}.riskbar .seg.s-low{background:var(--low)}.riskbar .seg.s-info{background:var(--info)}
.legend{display:flex;flex-wrap:wrap;gap:16px;margin-top:14px;font-size:12px}
.legend .li{display:flex;align-items:center;gap:7px;color:var(--ink2)}
.legend .li .dot{width:9px;height:9px;border-radius:3px}
.legend .li b{color:var(--ink);font-variant-numeric:tabular-nums}

/* ---- generic content ---- */
.kvtable{width:100%;border-collapse:collapse;font-size:13.5px;margin:8px 0}
.kvtable td{padding:12px 4px;border-bottom:1px solid var(--hair-soft);vertical-align:top}
.kvtable td.k{color:var(--ink3);width:210px;font-weight:600}
.kvtable tr:last-child td{border-bottom:none}
.callout{border:1px solid var(--hair);border-left:3px solid var(--accent);background:var(--accent-wash);
  padding:14px 18px;border-radius:10px;margin:18px 0;font-size:13px;color:var(--ink2)}
.callout.warn{border-left-color:var(--high);background:var(--high-wash)}
.callout b{color:var(--ink)}

/* ---- findings index ---- */
.idxtable{width:100%;border-collapse:collapse;font-size:13.5px;margin-top:10px}
.idxtable th{text-align:left;font-size:10px;letter-spacing:.1em;text-transform:uppercase;color:var(--ink3);
  padding:0 12px 10px;border-bottom:1px solid var(--hair);font-weight:700}
.idxtable td{padding:13px 12px;border-bottom:1px solid var(--hair-soft);vertical-align:middle}
.idxtable tr:hover td{background:var(--wash)}
.idxtable a{font-weight:600;color:var(--ink)}.idxtable a:hover{color:var(--accent)}
.idxcount{color:var(--ink4);font-variant-numeric:tabular-nums;font-weight:700;font-size:12px}
.sevtag{display:inline-flex;align-items:center;font-size:10px;font-weight:800;text-transform:uppercase;letter-spacing:.04em;
  padding:3px 9px;border-radius:6px}
.sevtag.critical{color:var(--crit);background:var(--crit-wash)}
.sevtag.high{color:var(--high);background:var(--high-wash)}
.sevtag.medium{color:var(--med);background:var(--med-wash)}
.sevtag.low{color:var(--low);background:var(--low-wash)}
.sevtag.info{color:var(--info);background:var(--info-wash)}
.conftag{font-size:12px;color:var(--ink3)}

/* group heading */
.grouphead{display:flex;align-items:baseline;gap:12px;margin:40px 0 4px;padding-bottom:12px;border-bottom:2px solid var(--ink)}
.grouphead .gc{font-size:12px;color:var(--ink3);font-weight:600}

/* ---- finding card ---- */
.finding{border:1px solid var(--hair);border-radius:16px;margin:18px 0;overflow:hidden;background:var(--paper);
  box-shadow:0 1px 2px rgba(20,30,60,.04)}
.finding>.top{display:flex;gap:16px;align-items:flex-start;padding:20px 24px 18px;position:relative}
.finding>.top::before{content:"";position:absolute;left:0;top:0;bottom:0;width:5px}
.finding.critical>.top::before{background:var(--crit)}.finding.high>.top::before{background:var(--high)}
.finding.medium>.top::before{background:var(--med)}.finding.low>.top::before{background:var(--low)}.finding.info>.top::before{background:var(--info)}
.finding .ftitle{flex:1;min-width:0}
.finding .ftitle .t{font-size:19px;font-weight:750;letter-spacing:-.02em;color:var(--ink);line-height:1.25}
.finding .badges{display:flex;flex-wrap:wrap;gap:7px;margin-top:9px}
.finding .loc{font-family:var(--mono);font-size:12px;color:var(--ink2);margin-top:11px;word-break:break-all;
  background:var(--wash);border:1px solid var(--hair-soft);border-radius:8px;padding:8px 11px}
.finding .loc .m{color:var(--accent);font-weight:700}
.badge{font-size:10.5px;font-weight:650;padding:3px 10px;border-radius:999px;border:1px solid var(--hair);color:var(--ink2);background:var(--wash)}
.badge.det{color:var(--accent-ink);border-color:#d3d4f7;background:var(--accent-wash)}
.badge.v-yes,.badge.conf-confirmed{color:#127a53;border-color:#bce8d3;background:#e8faf1}
.badge.v-no{color:var(--high);border-color:#f3d6bf;background:var(--high-wash)}
.badge.conf-firm{color:var(--accent-ink);border-color:#d3d4f7;background:var(--accent-wash)}
.badge.conf-tentative{color:var(--ink3)}
.verifyhow{border:1px solid #f3d6bf;background:var(--high-wash);border-radius:11px;padding:14px 17px}
.verifyhow>.h{color:var(--high)}
.verifysteps{margin:10px 0 0;padding-left:20px;font-size:14px;color:var(--ink);max-width:72ch}
.verifysteps li{margin:6px 0}
.fbody{padding:2px 24px 22px}
.block{margin:20px 0}
.block>.h{font-size:11px;font-weight:800;letter-spacing:.09em;text-transform:uppercase;color:var(--ink3);margin-bottom:9px}
.prose{font-size:14px;color:var(--ink2);max-width:70ch}
.reason{font-size:14px;color:var(--ink);background:var(--wash);border:1px solid var(--hair);border-radius:11px;padding:14px 17px;max-width:none}
.chiprow{display:flex;flex-wrap:wrap;gap:8px}
.chip{font-size:11.5px;font-family:var(--mono);color:var(--ink2);background:var(--wash);border:1px solid var(--hair);border-radius:7px;padding:4px 10px}
.reflist{margin:2px 0 0;padding-left:0;list-style:none;font-size:13.5px}
.reflist li{margin:6px 0;padding-left:18px;position:relative}
.reflist li::before{content:"→";position:absolute;left:0;color:var(--accent)}
pre{font-family:var(--mono);font-size:12px;line-height:1.6;background:var(--code-bg);color:var(--code-ink);
  border-radius:12px;padding:15px 17px;overflow-x:auto;white-space:pre-wrap;word-break:break-word;margin:0;
  box-shadow:inset 0 0 0 1px var(--code-line)}
pre.payload{background:#1a1206;color:#ffcf8b;box-shadow:inset 0 0 0 1px #3a2a10}
pre.repro{background:#08140d;color:#9ff0c0;box-shadow:inset 0 0 0 1px #14311f}
.proof{display:flex;flex-direction:column;gap:14px;margin-top:6px}
.pane{min-width:0}
.proof pre{max-height:560px;overflow:auto}
.body-print{display:none}   /* screen shows the full scrollable body; print swaps in the excerpt */
.pane .plbl{font-size:10px;font-weight:800;letter-spacing:.09em;text-transform:uppercase;color:var(--ink3);margin-bottom:7px;display:flex;justify-content:space-between}
.pane .plbl span{color:var(--accent)}
.exlabel{font-size:12.5px;font-weight:700;color:var(--ink2);margin:16px 0 8px}
.exchsep{font-size:10.5px;letter-spacing:.09em;text-transform:uppercase;color:var(--ink4);margin:20px 0 8px;padding-top:12px;border-top:1px dashed var(--hair)}
.req{color:#8fd0ff}.st2{color:#7ee0a0}.st3{color:#ffd591}.st4{color:#ffab7a}.st5{color:#ff8fa0}.mt{color:#7d8694}
.rawwrap summary{cursor:pointer;font-size:12px;color:var(--ink3);font-weight:600;padding:8px 0;list-style:none}
.rawwrap summary::-webkit-details-marker{display:none}
.rawwrap summary::before{content:"▸ ";color:var(--accent)}
.rawwrap[open] summary::before{content:"▾ "}
.remedy{font-size:14px;color:var(--ink);background:#e8faf1;border:1px solid #c6ecd6;border-radius:12px;padding:15px 18px}

/* ---- appendix ---- */
.stats{display:grid;grid-template-columns:repeat(4,1fr);gap:14px;margin:16px 0}
.statc{border:1px solid var(--hair);border-radius:13px;padding:16px 18px;background:var(--wash)}
.statc .n{font-size:28px;font-weight:800;letter-spacing:-.02em;color:var(--ink)}
.statc .l{font-size:11px;letter-spacing:.03em;color:var(--ink3);margin-top:4px}
.engtable{width:100%;border-collapse:collapse;font-size:13px;margin-top:10px}
.engtable th{text-align:left;font-size:10px;letter-spacing:.08em;text-transform:uppercase;color:var(--ink3);padding:0 10px 9px;border-bottom:1px solid var(--hair);font-weight:700}
.engtable td{padding:11px 10px;border-bottom:1px solid var(--hair-soft)}
.dot{display:inline-block;width:8px;height:8px;border-radius:50%;margin-right:7px}
.dot.ok{background:#12a150}.dot.no{background:var(--crit)}
.footer{padding:26px 68px 46px;color:var(--ink4);font-size:11px;text-align:center;border-top:1px solid var(--hair)}

/* ---- print / PDF: each finding on its own page ---- */
@media print{
  html,body{background:#fff}
  .report{max-width:none;box-shadow:none;margin:0}
  a{color:var(--ink)}
  /* page margins are owned by @page (below) so every printed page — including
     mid-finding overflow pages — gets a consistent safe area; drop the section
     horizontal padding here so the two don't stack into a huge double margin */
  .pad{padding-left:0;padding-right:0}
  .cover{min-height:100vh;page-break-after:always;break-after:page;page:cover}
  .section{page-break-before:always;break-before:page}
  .section.first{page-break-before:avoid;break-before:avoid}
  h2,h3{page-break-after:avoid;break-after:avoid}
  .grouphead{page-break-before:always;break-before:page}
  /* Findings FLOW down the page instead of each forcing a new page (which
     ballooned the PDF to 100+ pages of mostly-blank sheets). Each finding's
     inner blocks still stay intact (.block etc. below); the title row stays
     glued to its first block so it never orphans at a page foot. */
  .finding{margin-top:18px;padding-top:2px}
  .finding:first-of-type{margin-top:6px}
  .finding .top{page-break-after:avoid;break-after:avoid}
  .nobreak{page-break-before:avoid!important;break-before:avoid!important}
  .block,.proof,.pane,.callout,.statc,.riskrow,.reason,.remedy{page-break-inside:avoid;break-inside:avoid}
  pre{white-space:pre-wrap}
  .proof pre{max-height:none;overflow:visible}   /* no scroll clipping in print */
  .body-screen{display:none}                     /* PDF: hide the full body… */
  .body-print{display:block}                     /* …and show the relevant excerpt instead */
  /* comfortable, consistent page margins (~0.6in) on every content page; the
     cover is a named page with zero margin so its dark panel stays full-bleed */
  @page{size:A4;margin:14mm 16mm 16mm 16mm}
  @page cover{margin:0}
}
"""

_JS = r"""
document.addEventListener('click',e=>{
  const t=e.target.closest('.finding>.top'); if(!t)return;
  const b=t.parentElement.querySelector('.fbody'); if(b) b.style.display = b.style.display==='none'?'':'none';
});
"""


# ---- rendering helpers -------------------------------------------------------

def _fmt_headers(h) -> str:
    if isinstance(h, dict):
        return "\n".join(f"{k}: {v}" for k, v in h.items())
    return str(h or "")


def _cap(text: str, limit: int | None) -> tuple[str, str]:
    """Truncate `text` to `limit` chars for concise mode; return (shown, note)."""
    text = text or ""
    if not limit or len(text) <= limit:
        return text, ""
    return text[:limit], f"\n\n[… {len(text) - limit:,} more bytes omitted in concise mode — see the full report for complete evidence]"


# Smart excerpt for the PRINT/PDF body (screen keeps the full scrollable body). Anchors on the parts
# of the body that actually prove the finding — the payload, the disclosed value, the sensitive
# marker — and collapses the rest, so a printed report shows relevant evidence instead of a mile of
# minified JS. Full bodies always remain in the xlsx/csv export.
_EXC_FULL_MAX = 1400      # bodies at/below this print whole
_EXC_CTX = 550            # chars of context around each anchor match
_EXC_HEAD, _EXC_TAIL = 480, 280   # head/tail shown when nothing anchors


def _needles(f: dict) -> list[str]:
    """Anchors to locate the relevant body region: the payload, the tested param, and notable
    tokens (emails, API keys, quoted JSON fields, long hex, Azure ACS ids) named in the finding."""
    import re
    nds: list[str] = []
    for k in ("payload", "param"):
        v = f.get(k)
        if v:
            nds.append(str(v))
    ev = " ".join(str(f.get(k) or "") for k in ("evidence", "verify_note", "detail"))
    for rx in (r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}",
               r"AIza[0-9A-Za-z_\-]{10,}|AKIA[0-9A-Z]{12,}|sk_[A-Za-z0-9]{10,}",
               r"\"([A-Za-z0-9_]{6,})\"", r"\b[0-9a-f]{16,}\b", r"8:acs:[0-9a-f\-]+"):
        for m in re.findall(rx, ev):
            nds.append(m if isinstance(m, str) else m[0])
    # de-dup, keep only anchors long enough to be specific
    seen, out = set(), []
    for n in nds:
        n = (n or "").strip()
        if len(n) >= 4 and n not in seen:
            seen.add(n)
            out.append(n)
    return out


def _smart_excerpt(text: str, needles: list[str]) -> tuple[str, bool]:
    """Return (excerpted_text, was_shortened). Small bodies pass through. Larger bodies are cut to a
    window around each anchor (merged), with '⋯ N chars omitted ⋯' markers; if nothing anchors, a
    head+tail slice is shown."""
    t = text or ""
    if len(t) <= _EXC_FULL_MAX:
        return t, False
    low = t.lower()
    spans: list[list[int]] = []
    for nd in needles or []:
        i = low.find(nd.lower())
        if i >= 0:
            spans.append([max(0, i - _EXC_CTX), min(len(t), i + len(nd) + _EXC_CTX)])
    if not spans:
        omitted = len(t) - _EXC_HEAD - _EXC_TAIL
        if omitted <= 0:
            return t, False
        return (t[:_EXC_HEAD] + f"\n\n      ⋯ {omitted:,} chars omitted — full body in the xlsx/csv "
                f"export ⋯\n\n" + t[-_EXC_TAIL:], True)
    spans.sort()
    merged = [spans[0]]
    for s, e in spans[1:]:
        if s <= merged[-1][1] + 100:
            merged[-1][1] = max(merged[-1][1], e)
        else:
            merged.append([s, e])
    out, prev = [], 0
    for s, e in merged:
        if s > prev:
            gap = s - prev
            out.append(f"      ⋯ {gap:,} {'leading ' if prev == 0 else ''}chars omitted ⋯\n")
        out.append(t[s:e])
        prev = e
    if prev < len(t):
        out.append(f"\n      ⋯ {len(t) - prev:,} trailing chars omitted — full body in the "
                   f"xlsx/csv export ⋯")
    return "".join(out), True


def _is_synthetic_exchange(e: dict) -> bool:
    """A placeholder exchange with no real captured response (status None, no headers, empty or
    'finding basis:' pseudo-body). Real captures and genuine attack exchanges are not synthetic."""
    if not isinstance(e, dict):
        return True
    resp = e.get("response") or {}
    req = e.get("request") or {}
    if isinstance(resp.get("status"), int) or resp.get("headers"):
        return False
    if str(req.get("body") or "").strip():
        return False
    body = str(resp.get("body") or "").lstrip()
    return body == "" or body.startswith(("finding basis:", "matched evidence", "ZAP alert:"))


def _real_exchanges(exlog: list) -> list:
    """Drop synthetic placeholder exchanges when at least one real captured exchange is present, so a
    finding's proof never shows a bogus 0-byte 'HTTP —' block alongside its real request/response."""
    exlog = [e for e in (exlog or []) if isinstance(e, dict)]
    real = [e for e in exlog if not _is_synthetic_exchange(e)]
    return real if real else exlog   # if ALL are synthetic, keep them (better a note than nothing)


def _render_exchange(ex: dict, body_cap: int | None = None, needles: list[str] | None = None,
                     excerpt: bool = True) -> str:
    """Render one request/response pane pair. On SCREEN the full body shows in a scroll box; for
    PRINT/PDF a smart excerpt (anchored on the finding's proof markers) is shown instead, unless
    `excerpt` is off. Small bodies render once for both."""
    req, resp = ex.get("request", {}) or {}, ex.get("response", {}) or {}
    needles = needles or []

    rl = f"{req.get('method', 'GET')} {req.get('url', '')}"
    req_prefix = f"<span class='req'>{_esc(rl)}</span>\n" + _esc(_fmt_headers(req.get("headers")))
    req_body = str(req.get("body") or "")

    st = resp.get("status")
    stcls = f"st{str(st)[0]}" if st else "st2"
    meta = []
    if resp.get("elapsed_ms") is not None:
        meta.append(f"{resp['elapsed_ms']} ms")
    if resp.get("size") is not None:
        meta.append(f"{resp['size']} B")
    resp_prefix = (f"<span class='{stcls}'>HTTP {_esc(st) if st is not None else '—'}</span>  "
                   f"<span class='mt'>{_esc(' · '.join(meta))}</span>\n"
                   + _esc(_fmt_headers(resp.get("headers"))))
    resp_body = str(resp.get("body", "") or "")
    if resp.get("truncated"):
        resp_body += "\n\n[response truncated]"

    def _pane(label: str, sub: str, prefix: str, body: str) -> str:
        shown, bnote = _cap(body, body_cap)          # concise-mode cap first (no-op in full mode)
        full = prefix + (("\n\n" + _esc(shown) + bnote) if shown else "")
        plbl = f"<div class='plbl'>{label}<span>{sub}</span></div>"
        exbody, cut = (("", False) if not excerpt else _smart_excerpt(shown, needles))
        if not cut:
            return f"<div class='pane'>{plbl}<pre>{full}</pre></div>"
        # screen = full scrollable body; print/PDF = the relevant excerpt (toggled by @media print)
        exfull = prefix + "\n\n" + _esc(exbody) + bnote
        return (f"<div class='pane'>{plbl}"
                f"<pre class='body-screen'>{full}</pre>"
                f"<pre class='body-print'>{exfull}</pre></div>")

    label = ex.get("label")
    lblhtml = f"<div class='exlabel'>▸ {_esc(label)}</div>" if label else ""
    return (lblhtml + "<div class='proof'>"
            + _pane("Request", "attack", req_prefix, req_body)
            + _pane("Response", "evidence", resp_prefix, resp_body)
            + "</div>")


def _render_finding(f: dict, anchor: str, nobreak: bool = False, concise: bool = False,
                    excerpt: bool = True) -> str:
    """MAX DETAIL: render every field the pipeline captured for this finding.
    In concise mode, medium/low/info findings cap giant response bodies + raw output;
    critical/high always keep full evidence."""
    cat = f.get("category", "other")
    meta = _meta_for(cat)
    sev = severity_for(f)   # verified/confidence-aware (not just the category base)
    # concise mode bounds giant blobs: a GENEROUS cap on crit/high (full request + headers +
    # substantial response body) and a tight cap on medium/low/info noise. The full report
    # (no --concise) keeps everything uncapped.
    if concise:
        hi = sev in ("critical", "high")
        body_cap, raw_cap = (6000, 4000) if hi else (1600, 1200)
    else:
        body_cap = raw_cap = None
    url = f.get("url", "")
    method = f.get("method", "GET")
    param = f.get("param")
    reason = f.get("evidence", "") or f.get("verify_note", "")
    tool = f.get("tool", "")
    exlog = f.get("evidence_log") or []
    detection = f.get("detection", "")
    confidence = f.get("confidence", "")
    payload = f.get("payload", "")
    raw = f.get("raw_output", "")
    repro = f.get("repro", "")
    verified = f.get("verified")

    badges = ""
    if detection:
        badges += f"<span class='badge det'>{_esc(detection)}</span>"
    if confidence:
        badges += f"<span class='badge conf-{_esc(confidence)}'>{_esc(confidence)}</span>"
    if verified is True:
        badges += "<span class='badge v-yes'>confirmed &mdash; independently verified</span>"
    else:
        # None here = detected but d4st did not independently confirm it (findings it actively
        # REFUTED as false positives, verified is False, are filtered out of the report upstream).
        badges += "<span class='badge v-no'>requires manual verification</span>"

    blocks = [f"<div class='block'><div class='h'>Description</div><div class='prose'>{_esc(meta['desc'])}</div></div>"]
    if reason:
        blocks.append("<div class='block'><div class='h'>Issue detail — why this is a finding</div>"
                      f"<div class='reason'>{_esc(reason)}</div></div>")
    chips = []
    if param:
        chips.append(f"<span class='chip'>parameter: {_esc(param)}</span>")
    chips.append(f"<span class='chip'>{_esc(meta['owasp'])}</span>")
    for c in meta["classes"]:
        chips.append(f"<span class='chip'>{_esc(c)}</span>")
    chips.append(f"<span class='chip'>detected by: {_esc(tool)}</span>")
    blocks.append("<div class='block'><div class='h'>Classifications</div>"
                  f"<div class='chiprow'>{''.join(chips)}</div></div>")
    if payload:
        blocks.append("<div class='block'><div class='h'>Payload</div>"
                      f"<pre class='payload'>{_esc(payload)}</pre></div>")
    exlog = _real_exchanges(exlog)   # never render a synthetic 0-byte placeholder when real proof exists
    if exlog:
        parts = []
        for i, ex in enumerate(exlog):
            if len(exlog) > 1:
                parts.append(f"<div class='exchsep'>exchange {i + 1} of {len(exlog)}</div>")
            parts.append(_render_exchange(ex, body_cap=body_cap, needles=_needles(f),
                                          excerpt=excerpt))
        blocks.append("<div class='block'><div class='h'>Proof — request / response "
                      f"({len(exlog)} exchange{'s' if len(exlog) != 1 else ''})</div>" + "".join(parts) + "</div>")
    elif not payload:
        blocks.append("<div class='block'><div class='h'>Evidence</div>"
                      f"<div class='reason'>{_esc(reason) or 'reported by ' + _esc(tool)}</div></div>")
    if raw and raw.strip() not in ("", "{}", "[]"):
        rawshown, rawnote = _cap(raw, raw_cap)
        blocks.append("<div class='block'><details class='rawwrap'><summary>Raw tool output "
                      f"({_esc(tool)})</summary><pre>{_esc(rawshown)}{rawnote}</pre></details></div>")
    if repro:
        blocks.append("<div class='block'><div class='h'>Reproduce</div>"
                      f"<pre class='repro'>{_esc(repro)}</pre></div>")
    if meta["refs"]:
        refs = "".join(f"<li><a href='{_esc(u)}'>{_esc(t)}</a></li>" for t, u in meta["refs"])
        blocks.append(f"<div class='block'><div class='h'>References</div><ul class='reflist'>{refs}</ul></div>")
    if verified is not True:
        blocks.append(_verify_block(cat))
    blocks.append(f"<div class='block'><div class='h'>Remediation</div><div class='remedy'>{_esc(meta['fix'])}</div></div>")

    nb = " nobreak" if nobreak else ""
    return f"""
    <div class="finding {sev}{nb}" id="{anchor}">
      <div class="top">
        <div class="ftitle">
          <div class="t">{_esc(meta['title'])}</div>
          <div class="badges"><span class="sevtag {sev}">{_esc(sev)}</span>{badges}</div>
          <div class="loc"><span class="m">{_esc(method)}</span> {_esc(url)}</div>
        </div>
      </div>
      <div class="fbody">{''.join(blocks)}</div>
    </div>"""


def build_report(result: dict, target: str = "", meta: dict | None = None,
                 concise: bool = False, excerpt: bool = True) -> str:
    """Render a scan result dict into a self-contained, client-grade HTML report.

    `meta` (report_meta) fills the cover / methodology: client, logo, scope, window,
    prepared_by, ref, confidential, when, profile.

    `excerpt` (default on): on screen the full request/response body shows in a scroll box; when
    PRINTED to PDF, a smart excerpt anchored on the finding's proof markers is shown instead, so the
    PDF stays manageable. Full bodies are always preserved in the xlsx/csv exports.
    """
    meta = meta or {}
    # Client deliverable shows real findings only: drop anything the verify pass REFUTED
    # (verified is False) — those are false positives d4st's own verification caught. They remain in
    # the raw result JSON for audit, but a refuted candidate is not a finding and must not ship.
    _surviving = [f for f in (result.get("findings", []) or []) if f.get("verified") is not False]
    # Adjudicated false positives (disposition == "false_positive"): candidates the engine
    # verified but a later analyst review proved benign/non-exploitable. They are NOT live
    # findings — excluded from every headline and severity count — but are retained in a
    # dedicated "False Positives (Adjudicated)" section with their adjudicated basis, for the
    # audit trail. This is distinct from a scanner-refuted candidate (verified is False, dropped
    # above): the split is driven by disposition so it holds regardless of the verified flag.
    fp_findings = [f for f in _surviving if f.get("disposition") == "false_positive"]
    findings = [f for f in _surviving if f.get("disposition") != "false_positive"]
    findings = sorted(findings, key=lambda f: (SEV_RANK.get(severity_for(f), 9),
                                               f.get("category", "")))
    fp_findings = sorted(fp_findings, key=lambda f: (SEV_RANK.get(
        str(f.get("adjudication_severity") or severity_for(f)).strip().lower()
        .replace("informational", "info"), 9), f.get("category", "")))
    sev_counts = Counter(severity_for(f) for f in findings)
    total = len(findings)
    from urllib.parse import urlsplit
    target = target or meta.get("target") or (findings[0]["url"] if findings else "target")
    host = urlsplit(target).netloc or target
    attn = sev_counts.get("critical", 0) + sev_counts.get("high", 0)

    groups: OrderedDict[str, list] = OrderedDict()
    for f in findings:
        groups.setdefault(f.get("category", "other"), []).append(f)

    sname = {"critical": "crit", "high": "high", "medium": "med", "low": "low", "info": "info"}

    # ---------- cover ----------
    logo = meta.get("logo")
    logo_html = f"<img class='logo' src='{_esc(logo)}' alt=''>" if logo else "<span class='bd'></span>"
    client = meta.get("client") or host
    confid = meta.get("confidential",
                       "CONFIDENTIAL — This report contains sensitive security findings and is intended solely "
                       "for the named recipient. Do not distribute without authorization.")
    sevstrip = "".join(
        f"<span class='sevchip'><span class='dot sd-{sname[s]}'></span><span class='n'>{sev_counts.get(s, 0)}</span> "
        f"{s.capitalize()}</span>" for s in SEV_ORDER if sev_counts.get(s, 0))
    cover_meta = [("Target scope", meta.get("scope") or target),
                  ("Assessment window", meta.get("window") or meta.get("when") or "—"),
                  ("Scan profile", (result.get("policy") or {}).get("name", meta.get("profile", "safe-deep"))),
                  ("Reference", meta.get("ref") or "—"),
                  ("Prepared by", meta.get("prepared_by") or "d4st")]
    cover_rows = "".join(f"<div class='k'>{_esc(k)}</div><div class='v'>{_esc(v)}</div>" for k, v in cover_meta)
    cover = f"""
    <section class="cover">
      <div class="brand">{logo_html}<span>d4st</span></div>
      <div class="spacer"></div>
      <div class="kicker">Web Application Security Assessment</div>
      <h1>Security Assessment Report</h1>
      <div class="client">{_esc(client)}</div>
      <div class="sevstrip">{sevstrip or "<span class='sevchip'>No findings</span>"}</div>
      <div class="meta">{cover_rows}</div>
      <div class="confid">{_esc(confid)}</div>
      <div class="spacer"></div>
      <div class="foot">Generated by d4st{(' · ' + _esc(meta.get('when'))) if meta.get('when') else ''}</div>
    </section>"""

    # ---------- executive summary ----------
    segs = "".join(
        f"<div class='seg s-{sname[s]}' style='flex:{sev_counts.get(s, 0)}' title='{s}'>{sev_counts.get(s, 0) or ''}</div>"
        for s in SEV_ORDER if sev_counts.get(s, 0))
    legend = "".join(
        f"<span class='li'><span class='dot sd-{sname[s]}'></span>{s.capitalize()} <b>{sev_counts.get(s, 0)}</b></span>"
        for s in SEV_ORDER)
    # `targets` may arrive as an int count OR as the list of injection-target
    # URLs; coerce to a count so the headline never dumps a raw URL list.
    _targets = result.get('targets', 0)
    _n_targets = (len(_targets)
                  if isinstance(_targets, (list, tuple, set, dict)) else _targets)
    tested = (f"exercising {len(result.get('urls', []) or [])} discovered URLs across "
              f"{_n_targets} injection targets")
    exec_html = f"""
    <section class="section first pad">
      <div class="eyebrow"><span class="num">01</span> Executive Summary <span class="rule"></span></div>
      <h2>What was found</h2>
      <p class="lead">This authenticated dynamic assessment of <b>{_esc(host)}</b> identified
        <b>{total}</b> finding{'s' if total != 1 else ''} — {_esc(_headline(sev_counts))} — {_esc(tested)}.</p>
      <div class="riskrow">
        <div class="bignum"><div class="n">{total}</div><div class="l">Total findings</div></div>
        <div class="divider"></div>
        <div class="bignum attn"><div class="n">{attn}</div><div class="l">Critical + High</div></div>
        <div class="riskbarwrap">
          <div class="riskbar">{segs or "<div class='seg s-info' style='flex:1'>0</div>"}</div>
          <div class="legend">{legend}</div>
        </div>
      </div>
    </section>"""

    # ---------- scope & methodology ----------
    pol = result.get("policy") or {}
    sess = result.get("session") or {}
    chain = result.get("chain") or []
    engines_ran = [c.get("engine") for c in chain if c.get("ran")]
    method_rows = [
        ("Target(s)", meta.get("scope") or target),
        ("Authentication", "Authenticated (captured session, re-validated during the run)" if sess
            else "Unauthenticated / as-configured"),
        ("Scan profile", pol.get("name", meta.get("profile", "safe-deep"))),
        ("Engines exercised", ", ".join(engines_ran) or "—"),
        ("Active testing", "Authorized active scanning (per-target authorization)"),
        ("Assessment window", meta.get("window") or meta.get("when") or "—"),
    ]
    mrows = "".join(f"<tr><td class='k'>{_esc(k)}</td><td>{_esc(v)}</td></tr>" for k, v in method_rows)
    sess_note = ""
    if sess.get("reauths"):
        sess_note = (f"<div class='callout warn'><b>Session note.</b> The authenticated session was "
                     f"re-established {sess['reauths']} time(s) during scanning"
                     + ("" if sess.get("authed_at_end") else ", and was not authenticated at scan end")
                     + " — some authenticated surface may be under-covered and warrants a re-run.</div>")
    method_html = f"""
    <section class="section pad">
      <div class="eyebrow"><span class="num">02</span> Scope &amp; Methodology <span class="rule"></span></div>
      <h2>How the assessment was performed</h2>
      <p class="prose">d4st chains best-in-class open-source scanners behind a single captured session,
        then deduplicates and, where possible, independently verifies each finding. Every finding in this
        report is backed by the actual request/response evidence captured during testing.</p>
      <table class="kvtable">{mrows}</table>
      {sess_note}
      <div class="callout"><b>Limitations.</b> Automated DAST covers the reachable, crawlable surface for the
        vulnerability classes tested; it does not replace a manual penetration test for business-logic flaws.
        Findings marked "tool-reported, unconfirmed" were not independently reproduced.</div>
    </section>"""

    # ---------- findings index ----------
    idx_rows = ""
    for cat, items in groups.items():
        m = _meta_for(cat)
        s = _group_severity(items)   # worst resolved severity across the group's findings
        first = items[0]
        conf = first.get("confidence") or ("verified" if first.get("verified") else "")
        loc = urlsplit(items[0].get("url", "")).path or items[0].get("url", "")
        idx_rows += (f"<tr><td><a href='#f-{cat}'>{_esc(m['title'])}</a> <span class='idxcount'>×{len(items)}</span></td>"
                     f"<td class='mono' style='font-size:11.5px;color:var(--ink3)'>{_esc(loc)}</td>"
                     f"<td><span class='sevtag {s}'>{_esc(s)}</span></td>"
                     f"<td class='conftag'>{_esc(conf)}</td></tr>")
    index_html = f"""
    <section class="section pad">
      <div class="eyebrow"><span class="num">03</span> Findings Summary <span class="rule"></span></div>
      <h2>Index of findings</h2>
      <table class="idxtable">
        <thead><tr><th>Issue type</th><th>Location</th><th>Severity</th><th>Confidence</th></tr></thead>
        <tbody>{idx_rows or "<tr><td colspan='4' class='muted'>No findings.</td></tr>"}</tbody>
      </table>
    </section>"""

    # ---------- detailed findings (grouped, max detail, per-finding page break) ----------
    detail_parts = []
    for gi, (cat, items) in enumerate(groups.items()):
        m = _meta_for(cat)
        gh_cls = "grouphead" + (" nobreak" if gi == 0 else "")
        detail_parts.append(f"<h3 class='{gh_cls}' id='f-{cat}'>{_esc(m['title'])}"
                            f"<span class='gc'>{len(items)} instance{'s' if len(items) != 1 else ''}</span></h3>")
        for ii, f in enumerate(items):
            detail_parts.append(_render_finding(f, f"f-{cat}-{ii}", nobreak=(ii == 0),
                                                concise=concise, excerpt=excerpt))
    findings_html = f"""
    <section class="section pad">
      <div class="eyebrow"><span class="num">04</span> Detailed Findings <span class="rule"></span></div>
      <h2>Findings &amp; evidence</h2>
      {''.join(detail_parts) if detail_parts else "<p class='muted'>No findings were identified for the classes tested.</p>"}
    </section>"""

    # ---------- false positives (adjudicated) ----------
    # A trailing section listing the candidates adjudicated as false positives, with the
    # adjudicated severity, verdict and basis. Excluded from the cover strip, the executive
    # summary and every severity count above; shown here only for completeness and audit.
    fp_html = ""
    if fp_findings:
        _fp_sevcls = {"critical": "critical", "high": "high", "medium": "medium",
                      "low": "low", "informational": "info", "info": "info"}
        fp_rows = ""
        for j, f in enumerate(fp_findings, 1):
            fm = _meta_for(f.get("category", "other"))
            adj = str(f.get("adjudication_severity") or severity_for(f)).strip()
            scls = _fp_sevcls.get(adj.lower(), "info")
            floc = urlsplit(f.get("url", "")).path or f.get("url", "")
            reason = f.get("adjudication_reason", "") or ""
            verdict = f.get("adjudication_verdict", "") or "False Positive"
            fp_rows += (f"<tr><td class='mono' style='color:var(--ink3)'>{j}</td>"
                        f"<td>{_esc(fm['title'])}</td>"
                        f"<td class='mono' style='font-size:11px;color:var(--ink3)'>{_esc(floc)}</td>"
                        f"<td><span class='sevtag {scls}'>{_esc(adj)}</span></td>"
                        f"<td class='conftag'>{_esc(verdict)}</td>"
                        f"<td style='font-size:11.5px;color:var(--ink2)'>{_esc(reason)}</td></tr>")
        fp_html = f"""
    <section class="section pad">
      <div class="eyebrow"><span class="num">05</span> False Positives (Adjudicated) <span class="rule"></span></div>
      <h2>Adjudicated false positives</h2>
      <p class="prose">The {len(fp_findings)} candidate{'s' if len(fp_findings) != 1 else ''} below were
        reviewed after scanning and determined to be false positives. They are excluded from the finding
        and severity counts above and are recorded here, with the adjudicated severity and the basis for
        each determination, for completeness and audit.</p>
      <table class="idxtable">
        <thead><tr><th>#</th><th>Issue type</th><th>Location</th><th>Adjudicated severity</th>
          <th>Verdict</th><th>Reason (adjudicated basis)</th></tr></thead>
        <tbody>{fp_rows}</tbody>
      </table>
    </section>"""

    # ---------- appendix ----------
    stat_cards = [("Discovered URLs", len(result.get("urls", []) or [])),
                  ("Injection targets", result.get("targets", 0)),
                  ("Findings", total),
                  ("Re-authentications", sess.get("reauths", 0))]
    scards = "".join(f"<div class='statc'><div class='n'>{_esc(v)}</div><div class='l'>{_esc(k)}</div></div>"
                     for k, v in stat_cards)
    warnings = result.get("warnings") or []
    warn_html = (f"<div class='callout warn'><b>Coverage gap.</b> Engines that did not fire: "
                 f"{_esc(', '.join(warnings))}.</div>") if warnings else ""
    eng_rows = ""
    for c in chain:
        ran = c.get("ran")
        eng_rows += (f"<tr><td><span class='dot {'ok' if ran else 'no'}'></span>{_esc(c.get('engine'))}</td>"
                     f"<td>{'ran' if ran else ('MISSING' if c.get('expected') else 'skipped')}</td>"
                     f"<td class='muted'>{_esc(c.get('note') or '—')}</td></tr>")
    appendix_html = f"""
    <section class="section pad">
      <div class="eyebrow"><span class="num">06</span> Appendix <span class="rule"></span></div>
      <h2>Coverage &amp; engine health</h2>
      <div class="stats">{scards}</div>
      {warn_html}
      <h3>Scanning engines</h3>
      <table class="engtable">
        <thead><tr><th>Engine</th><th>Status</th><th>Note</th></tr></thead>
        <tbody>{eng_rows or "<tr><td colspan='3' class='muted'>—</td></tr>"}</tbody>
      </table>
      <h3>About this report</h3>
      <p class="prose muted">Produced by d4st, a self-hosted open-source DAST appliance. Every finding is
        backed by the actual request/response evidence captured during the authorized assessment. Severity
        reflects the vulnerability class and observed impact; no aggregate letter grade is assigned.</p>
    </section>"""

    return _dedash_prose(f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Security Assessment — {_esc(host)}</title>
<style>{_CSS}</style></head><body><div class="report">
  {cover}
  {exec_html}
  {method_html}
  {index_html}
  {findings_html}
  {fp_html}
  {appendix_html}
  <div class="footer">d4st · {_esc(client)} · {_esc(meta.get('ref') or host)} · confidential</div>
</div><script>{_JS}</script></body></html>""")


def render_pdf(html: str, out_path: str | None = None) -> bytes:
    """Render report HTML to a real PDF via Playwright/Chromium (already a dependency).
    Honors the print stylesheet + per-finding page breaks and adds page numbers — far more
    reliable than a manual browser print. Writes to `out_path` if given; always returns the
    PDF bytes (used by the console's PDF export endpoint)."""
    try:
        from playwright.sync_api import sync_playwright
    except Exception as e:
        raise RuntimeError("Playwright is required for PDF output. Install it with:\n"
                           "  pip install playwright && python -m playwright install chromium") from e
    footer = ("<div style=\"font-family:-apple-system,Segoe UI,Roboto,sans-serif;font-size:8px;color:#8b93a3;"
              "width:100%;padding:0 16mm;display:flex;justify-content:space-between;\">"
              "<span>d4st · confidential</span>"
              "<span>Page <span class=\"pageNumber\"></span> of <span class=\"totalPages\"></span></span></div>")
    with sync_playwright() as p:
        browser = p.chromium.launch(args=["--no-sandbox"])
        page = browser.new_page()
        page.set_content(html, wait_until="load")
        page.emulate_media(media="print")
        # Margins are owned by the print stylesheet's @page rules (comfortable ~0.6in
        # safe area on content pages; a named full-bleed @page for the dark cover).
        # prefer_css_page_size lets those per-page margins drive the layout so even
        # mid-finding overflow pages stay inside the safe area — a single global
        # page.pdf margin can't do that and left content running to the page edges.
        pdf_bytes = page.pdf(format="A4", print_background=True, prefer_css_page_size=True,
                             display_header_footer=True, header_template="<div></div>", footer_template=footer)
        browser.close()
    if out_path:
        with open(out_path, "wb") as fh:
            fh.write(pdf_bytes)
    return pdf_bytes


def main(argv=None):
    import argparse
    import json
    import os
    ap = argparse.ArgumentParser(description="Render a d4st scan result JSON to a client-grade HTML/PDF report.")
    ap.add_argument("scan", help="engagement result JSON")
    ap.add_argument("-o", "--out", default=None, help="output path (.html or .pdf)")
    ap.add_argument("-t", "--target", default="", help="target URL/host label")
    ap.add_argument("--client", default=None, help="client / organisation name (cover)")
    ap.add_argument("--scope", default=None, help="scope description (cover)")
    ap.add_argument("--window", default=None, help="assessment window")
    ap.add_argument("--prepared-by", default=None, help="preparer / firm (cover)")
    ap.add_argument("--ref", default=None, help="engagement reference id")
    ap.add_argument("--logo", default=None, help="logo path or data-URI for the cover")
    ap.add_argument("--when", default=None, help="report date string")
    ap.add_argument("--pdf", action="store_true", help="also render a PDF alongside the HTML")
    ap.add_argument("--concise", action="store_true",
                    help="cap giant response bodies / raw output on medium/low/info findings "
                         "(critical & high keep full evidence)")
    ap.add_argument("--open", action="store_true", help="open the report after writing")
    a = ap.parse_args(argv)
    with open(a.scan, encoding="utf-8") as fh:
        result = json.load(fh)
    rmeta = {k: v for k, v in dict(client=a.client, scope=a.scope, window=a.window,
             prepared_by=a.prepared_by, ref=a.ref, logo=a.logo, when=a.when).items() if v is not None}
    html = build_report(result, target=a.target, meta=rmeta, concise=a.concise)
    out = a.out or (a.scan.rsplit(".", 1)[0] + "_report.html")
    if out.lower().endswith(".pdf"):
        render_pdf(html, out)
        print(f"report -> {out}")
    else:
        with open(out, "w", encoding="utf-8") as fh:
            fh.write(html)
        print(f"report -> {out}")
        if a.pdf:
            pdfp = out.rsplit(".", 1)[0] + ".pdf"
            render_pdf(html, pdfp)
            print(f"report -> {pdfp}")
    if a.open:
        import webbrowser
        webbrowser.open("file://" + os.path.abspath(out))


if __name__ == "__main__":
    main()
