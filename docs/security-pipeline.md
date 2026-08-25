# Security Pipeline

Secure Commerce Lab is being built into a full Application Security /
DevSecOps demonstration: developer changes flow through a security
pipeline (SAST → SCA → Secret Detection → DAST → Security Gate) before
they can merge. This document is written incrementally, one tool per
phase, alongside the corresponding `.github/workflows/*.yml` file. It
currently covers **SAST (Semgrep)**, **SCA (Trivy)**, **Secret Detection
(Gitleaks)**, and **DAST (OWASP ZAP)** — the first four phases
implemented.

## SAST (Semgrep)

SAST (Static Application Security Testing) analyzes source code without
running it, looking for patterns known to be dangerous: unsafe use of a
crypto/auth API, string-built SQL, disabled security checks, and similar
code-level red flags. It runs fast, needs no running application or test
data, and catches issues at the earliest possible point — before a PR
merges. Its fundamental limitation is that it reasons about *code shape*,
not *business meaning*: it cannot know that "this field shouldn't be
writable by a non-admin" or "this endpoint should check ownership" unless
that rule is checked by an actual line of code it can pattern-match
against.

[Semgrep](https://semgrep.dev/) is the SAST tool used here. It scans the
application source (`app/`) with community rulesets aimed at Python
security auditing:

- `p/security-audit` — general security-relevant code patterns
- `p/python` — Python-specific security rules
- `p/owasp-top-ten` — rules mapped to OWASP Top 10 categories
- `p/cwe-top-25` — rules mapped to the CWE Top 25 most dangerous weaknesses

These are broad, well-maintained community packs appropriate for a
Python/FastAPI codebase; no vulnerability in this repo was modified to
make it more or less detectable — the goal of this phase was to observe
Semgrep's real capabilities and blind spots against the vulnerabilities
already introduced on `feat/vulnerable-application`.

### Configuration

Workflow file: [`.github/workflows/security-sast.yml`](../.github/workflows/security-sast.yml)

```bash
semgrep scan \
  --config=p/security-audit \
  --config=p/python \
  --config=p/owasp-top-ten \
  --config=p/cwe-top-25 \
  --severity=ERROR \
  --sarif --output=semgrep-results.sarif \
  --error \
  app/
```

- **Scope**: only `app/` (the FastAPI application source) is scanned —
  not `tests/`, `docs/`, `alembic/`, or `lab/`.
- **Severity filter**: `--severity=ERROR` keeps only Semgrep's own
  highest native severity level (`ERROR`; the other native levels are
  `WARNING` and `INFO`). This is Semgrep's built-in severity, not a value
  invented for this project.
- **Output**: results are written as SARIF, which is both uploaded to
  GitHub's Security tab (`github/codeql-action/upload-sarif`) for
  inline, per-line annotations, and kept as a downloadable workflow
  artifact.

### Pipeline execution

The workflow (`security-sast.yml`) runs on:

- every `push` to `main`
- every `pull_request` targeting `main`

### Security Gate

The `--error` flag makes `semgrep scan` exit with a non-zero status if
any finding at or above the `--severity=ERROR` threshold remains after
filtering. A non-zero exit status fails the GitHub Actions job, which in
turn blocks the check on the pull request. Findings below `ERROR`
(`WARNING`/`INFO`) are not currently gating — they would still appear in
the uploaded SARIF/Security tab, but do not fail the build. This
single-tool gate is intentionally simple; a multi-tool, configurable
gate (deciding how Semgrep + Trivy + Gitleaks + ZAP findings combine into
one PASS/FAIL decision) is planned for a later phase once all scanners
exist.

### Limitations

Running this exact configuration against the current, intentionally
vulnerable `app/` source produced **2 findings**, both at `ERROR`
severity:

| # | Rule | File | Vulnerability it corresponds to |
|---|---|---|---|
| 1 | `python.jwt.security.unverified-jwt-decode.unverified-jwt-decode` | `app/core/security.py:36` | [JWT weakness](security/jwt-weakness.md) (`verify_signature: False`) |
| 2 | `python.sqlalchemy.security.audit.avoid-sqlalchemy-text.avoid-sqlalchemy-text` | `app/repositories/product_repository.py:20` | [SQL Injection](security/sql-injection.md) (raw `text()` with f-string interpolation) |

Semgrep did **not** flag any of the following, despite all being present
in the same codebase:

| Vulnerability | Why Semgrep (pattern-matching SAST) misses it |
|---|---|
| [BOLA / IDOR](security/bola.md) | The vulnerable code is the *absence* of an `if order.user_id != requesting_user_id` check. Semgrep matches patterns that exist in code; it has no general rule for "an authorization check that should be here but isn't," since that requires understanding the intended access-control model of this specific application. |
| [SSRF](security/ssrf.md) | Detecting this needs a taint rule that knows `httpx.get(user_controlled_url)` is a dangerous sink for *this* framework. The community packs used here include SSRF rules for `requests`/Flask/Django patterns, but not one covering `httpx.get()` with FastAPI request-body input as the source — a custom or Pro-engine taint rule would be needed. |
| [Path Traversal](security/path-traversal.md) | Same taint-tracking gap: `Path(settings.RECEIPTS_DIR) / filename` reaching `.read_text()` is a path-traversal sink, but no loaded rule traces a FastAPI `Query(...)` parameter into a `pathlib` join as a source→sink pair. |
| [Mass Assignment](security/mass-assignment.md) | Purely a data-modeling/business-logic issue — a `role` field exists on a Pydantic schema and is applied via a plain `if data.role is not None: user.role = data.role`. Nothing here is syntactically different from any other legitimate field update; Semgrep cannot know `role` is privileged without domain-specific knowledge. |
| [Weak Password Policy](security/weak-password-policy.md) | `Field(min_length=1, ...)` is syntactically ordinary Pydantic validation. There is no generic rule for "this minimum length is too low for a password field" — that requires knowing the field is a password *and* having an opinion on acceptable length, which is a policy judgment, not a code pattern. |
| [Missing Login Rate Limit](security/missing-login-rate-limit.md) | This is an absence-of-control issue with no code pattern to match against at all — there is nothing "wrong" in the code Semgrep can point to, only something missing across the whole request-handling pipeline. |

**Takeaway**: this run demonstrates SAST's real, narrow strength —
catching *locally-visible, syntactically-recognizable* misuse of a
security-sensitive API (an unverified JWT decode call, a raw SQL string
build) — and its equally real limitation: it cannot substitute for
authorization-model review, threat modeling, or dynamic testing (DAST),
which is exactly why this pipeline adds Trivy below, and plans Gitleaks
and OWASP ZAP in later phases, rather than relying on SAST alone.

## SCA (Trivy)

SCA (Software Composition Analysis) doesn't analyze code *written* by the
project — it analyzes the code the project *depends on*: pinned package
versions and OS packages, checked against public vulnerability databases
(NVD, GHSA, distro security trackers) for known CVEs. Unlike SAST, it
finds nothing about custom application logic; its value is catching
"you're shipping a library/OS package with a publicly known, sometimes
actively exploited vulnerability," which is a completely different risk
class from the hand-written bugs SAST looks for.

[Trivy](https://trivy.dev/) is the SCA tool used here, run in two modes
against two different targets:

- **Filesystem scan** (`trivy fs`) against `requirements.txt` — the
  traditional meaning of SCA: known CVEs in the pinned Python
  dependencies this application code directly imports.
- **Image scan** (`trivy image`) against the actual Docker image built
  from this repo's `Dockerfile` — container dependencies: the Debian
  base OS packages *and* the Python packages as installed into the final
  image, together, matching what is really shipped and deployed.

### Configuration

Workflow file: [`.github/workflows/security-sca.yml`](../.github/workflows/security-sca.yml)

```bash
# Python dependencies
trivy fs --scanners vuln --severity CRITICAL,HIGH \
  --format sarif --output trivy-fs-results.sarif --exit-code 1 \
  requirements.txt

# Container dependencies (after `docker build -t secure-commerce-lab-api:ci .`)
trivy image --scanners vuln --severity CRITICAL,HIGH \
  --format sarif --output trivy-image-results.sarif --exit-code 1 \
  secure-commerce-lab-api:ci
```

- **Scope**: `requirements.txt` for the filesystem scan; the built
  application image (OS layer + installed Python packages) for the image
  scan. The Trivy CLI runs via its official `aquasec/trivy` container
  image, pinned to `0.74.0` rather than `latest`, so the pipeline's own
  supply chain doesn't silently drift.
- **Severity filter**: `--severity CRITICAL,HIGH` — Trivy's own native
  severity levels (it also has `MEDIUM`/`LOW`/`UNKNOWN`, not requested
  here). Not an invented scale.
- **Output**: both scans write SARIF, uploaded to GitHub's Security tab
  under separate categories (`trivy-fs`, `trivy-image`) so findings from
  each target stay distinguishable, and kept as downloadable workflow
  artifacts.

### Pipeline execution

The workflow (`security-sca.yml`) runs on:

- every `push` to `main`
- every `pull_request` targeting `main`

Both scan steps run independently (`if: always()` on the image-scan
steps), so a failing filesystem scan does not prevent the image scan from
also running and reporting — both sets of findings are always produced
in the same job run.

### Security Gate

`--exit-code 1` makes each `trivy` invocation exit non-zero if any
finding at `CRITICAL` or `HIGH` severity remains after filtering. Either
scan failing fails the GitHub Actions job, which blocks the check on the
pull request. `MEDIUM`/`LOW` findings are not currently gating — as with
the Semgrep gate, this is deliberately simple for now; a configurable,
per-severity policy across every scanner is planned for the centralized
Security Gate phase.

### Limitations

Running this exact configuration against the current `requirements.txt`
and the built application image produced real, unmodified findings —
nothing here was staged or adjusted to make Trivy succeed or fail:

**Filesystem scan** (`requirements.txt`, `CRITICAL`+`HIGH`+`MEDIUM` for a
complete picture): **11 findings** — 0 CRITICAL, 6 HIGH, 5 MEDIUM.

| Package | Installed | Notable CVE | Severity |
|---|---|---|---|
| PyJWT | 2.9.0 | CVE-2026-48526 — authentication bypass via forged JWTs | HIGH |
| PyJWT | 2.9.0 | CVE-2026-32597 — accepts unknown `crit` header extensions | HIGH |
| PyJWT | 2.9.0 | CVE-2026-48522 — SSRF via uncontrolled URL fetch in `PyJWKClient` | MEDIUM |
| python-multipart | 0.0.9 | CVE-2024-53981 — DoS via malformed multipart boundary | HIGH |
| python-multipart | 0.0.9 | CVE-2026-24486 — arbitrary file write via path traversal | HIGH |
| pytest | 8.3.3 | CVE-2025-71176 — DoS/privilege escalation via insecure temp dir | HIGH |

Notably, **PyJWT itself carries a known authentication-bypass CVE** on
top of this codebase's own [JWT weakness](security/jwt-weakness.md) — two
independent findings (one from Semgrep on our code, one from Trivy on our
dependency) pointing at the same broad risk area from different angles.

**Image scan** (`CRITICAL`+`HIGH`+`MEDIUM`, at the time of this writing):
**85 findings** — 3 CRITICAL, 24 HIGH, 58 MEDIUM. The 3 CRITICALs are all
in `perl-base` (a transitive Debian base-image package this application
never invokes), with no fixed version yet published upstream — a
realistic SCA experience: a "CRITICAL" that is real at the package level
but very unlikely to be reachable/exploitable given how this specific
image is actually used. The remaining findings span dozens of other
Debian OS packages pulled in by the `python:3.12-slim` base image, plus
the same Python-level findings the filesystem scan already reported.

What Trivy does **not** do, by design, that is worth being explicit
about:

| Gap | Why |
|---|---|
| Reachability analysis | Trivy reports a CVE if the vulnerable package/version is present, regardless of whether the vulnerable code path is ever actually called by this application (the `perl-base` CRITICALs above are the clearest example). |
| Custom application code | Trivy's SCA mode never looks at `app/`; a hand-written vulnerability like BOLA or Mass Assignment is completely outside its scope by design — that's what Semgrep (and later, DAST) is for. |
| License/supply-chain provenance beyond CVEs | This phase only enables the `vuln` scanner; Trivy also supports license scanning and misconfiguration scanning, neither enabled here. |

**Takeaway**: SCA and SAST answer different questions — "is a component
I depend on known-vulnerable?" versus "did I write something dangerous?"
— and this run shows both tools finding real, distinct issues (Trivy
found nothing Semgrep found, and vice versa), reinforcing why the full
pipeline layers multiple tool types rather than trusting any single scan
type to be sufficient.

## Secret Detection (Gitleaks)

Secret detection answers a third, still-different question: "did a real
credential ever get committed to this repository?" — not "is this code
dangerous" (SAST) or "does a dependency have a known CVE" (SCA), but "is
there an API key, password, or token sitting in git history that an
attacker could just read." It matters even for code that's since been
"fixed," because git history is permanent by default: a secret pushed and
then deleted in a later commit is still fully readable by anyone who
clones the repo, unless the history itself is rewritten.

[Gitleaks](https://github.com/gitleaks/gitleaks) is the tool used here.
It scans the **entire git history** (`gitleaks git`, not just the current
working tree) against its default ruleset of regex/entropy detectors for
common secret shapes (cloud provider keys, private keys, generic
high-entropy strings that look like tokens, etc.).

### Configuration

Workflow file: [`.github/workflows/security-secrets.yml`](../.github/workflows/security-secrets.yml)

```bash
gitleaks git /repo \
  --report-format sarif \
  --report-path gitleaks-results.sarif \
  --exit-code 1 \
  --verbose
```

- **Scope**: the full repository, full git history — every commit, not
  a diff or the latest tree only. `actions/checkout` is configured with
  `fetch-depth: 0` for this reason (the default shallow checkout would
  hide most of the history from the scanner).
- **Allowlist**: [`.gitleaksignore`](../.gitleaksignore), picked up
  automatically. It contains exactly two fingerprinted entries — see
  Limitations below for what they are and why they're there. Nothing is
  broadly disabled; each entry is a specific `commit:file:rule:line`
  fingerprint, manually triaged.
- **Output**: results are written as SARIF, uploaded to GitHub's Security
  tab under the `gitleaks` category, and kept as a downloadable workflow
  artifact.

### Pipeline execution

The workflow (`security-secrets.yml`) runs on:

- every `push` to `main`
- every `pull_request` targeting `main`

### Security Gate

Gitleaks' own default behavior is the gate: it exits with code `1` if any
non-allowlisted finding remains, which fails the GitHub Actions job and
blocks the PR check. Unlike Semgrep/Trivy, Gitleaks does not have a
severity scale to filter by — a leaked secret is binary: either something
matched a detector or it didn't, so there is no "informational vs.
blocking" tier here to configure.

### Limitations

Scanning this repository's actual git history (unmodified — nothing was
staged to make this scan pass or fail) surfaced **2 findings**, both in
the same commit and file:

| File | Rule | What matched |
|---|---|---|
| `docs/security/bola.md:79` | `generic-api-key` | The example attacker password (`AttackerPass123`) used in the BOLA reproduction curl commands |
| `docs/security/bola.md:80` | `generic-api-key` | Same value, second occurrence a line later |

Both are **confirmed false positives**: they are illustrative
credentials inside our own vulnerability documentation, written to
demonstrate an attack against the lab, never connected to any real
account, database, or deployment. This is a genuinely common outcome of
rolling out secret scanning on a real repository — documentation and
test fixtures routinely contain password-shaped strings — and the
correct response is exactly what was done here: manually confirm each
finding is not a real secret, then add its specific fingerprint (not a
blanket file/rule exclusion) to `.gitleaksignore` with a comment
explaining the decision, so the finding is silenced *specifically* rather
than opening a gap a real future secret could hide in.

What Gitleaks does **not** do, by design:

| Gap | Why |
|---|---|
| No live validation | Gitleaks pattern-matches secret *shapes*; it never calls out to AWS/GitHub/etc. to check whether a matched key is still active. A matched-but-already-rotated key still fires. |
| No app-code or dependency awareness | Entirely orthogonal to Semgrep and Trivy — it would never notice a SQL injection or a vulnerable package, only literal secret-shaped strings in the diff/history. |
| Recall depends on its ruleset | A secret format Gitleaks' default rules don't recognize (an internal, custom-shaped token, for example) will not be flagged; secret detection is only as good as its pattern library. |

**Takeaway**: this run found zero real secrets (a genuinely good sign for
this codebase) but still exercised the full triage workflow a real
finding would require — confirming that a "positive" result needs a human
judgment call, not just a pattern match, before it's dismissed or acted
on.

## DAST (OWASP ZAP)

DAST (Dynamic Application Security Testing) is the odd one out among the
first three phases: instead of reading code, it attacks a **running**
instance of the application from the outside, exactly like a black-box
attacker would — no access to source, no knowledge of the internal
implementation, only whatever the live HTTP API exposes. This is the
first tool in this pipeline that can catch a real, end-to-end exploitable
condition (an actual `500 Internal Server Error` triggered by a
malicious payload) rather than a suspicious-looking pattern in source or
a known-vulnerable dependency version.

[OWASP ZAP](https://www.zaproxy.org/) is the DAST tool used here, run
with `zap-api-scan.py` — ZAP's scan mode built specifically for REST
APIs described by an OpenAPI/Swagger definition, rather than the
HTML-spidering `zap-baseline.py` mode meant for traditional web UIs. It
reads this project's own `/openapi.json` (generated by FastAPI directly
from the route definitions), builds requests for every documented
endpoint/parameter, and runs ZAP's passive scan (analyzing every
response) plus active scan (injecting attack payloads into parameters)
against them.

**This scan only ever runs against this lab's own stack.** The workflow
builds and starts the exact `docker-compose.yml` defined in this
repository (`db` + `api` + `internal-service`) and points ZAP at
`http://localhost:8000` — never at an external host.

### Configuration

Workflow file: [`.github/workflows/security-dast.yml`](../.github/workflows/security-dast.yml)

```
GitHub Actions runner
        │
        ▼
docker compose up --build -d   (db → api → internal-service)
        │
        ▼
wait for GET /api/v1/health == 200
        │
        ▼
zap-api-scan.py -t http://localhost:8000/openapi.json -f openapi
        │
        ▼
zap-report.html / .json / .md   → uploaded as workflow artifacts
        │
        ▼
docker compose down -v          (always runs, even on failure)
```

- **Scope**: this scan is currently **unauthenticated** — it calls the
  API with no JWT at all. See Limitations for exactly what this does and
  does not exercise.
- **Target discovery**: driven entirely by this app's own OpenAPI spec
  (`-f openapi`), not a generic crawl — every documented endpoint and
  parameter is a candidate for both passive and active testing.
- **Output**: `zap-api-scan.py` doesn't produce SARIF the way Semgrep and
  Trivy do, so this phase uploads its native HTML, JSON, and Markdown
  reports as workflow artifacts instead (no GitHub Security tab
  integration yet for this scanner).

### Pipeline execution

The workflow (`security-dast.yml`) runs on:

- every `push` to `main`
- every `pull_request` targeting `main`

Unlike the other three workflows, this one has real infrastructure to
stand up first: it runs `docker compose up --build -d`, polls
`GET /api/v1/health` for up to 60 seconds before scanning, and always
tears the stack down (`docker compose down -v`, via `if: always()`) even
if the scan step fails — so a failed security gate never leaves a stack
running on the runner.

### Security Gate

`zap-api-scan.py`'s own exit code is the gate, used as-is with no custom
rules file: it returns non-zero if any alert (`WARN` or `FAIL` level) was
found, which fails the GitHub Actions job. As with the other phases, this
is intentionally the tool's plain default behavior rather than a
severity threshold invented for this project; a configurable,
per-severity policy across every scanner is planned for the centralized
Security Gate phase.

### Limitations

Running this exact scan against the lab stack (unmodified — the
vulnerabilities were not adjusted to make ZAP's job easier or harder)
produced **4 `WARN` findings, 0 `FAIL`**, exit code `2`:

| Risk | Finding | CWE | Where |
|---|---|---|---|
| High (confidence: Low) | SQL Injection [40018] | CWE-89 | `GET /api/v1/products?search='` → `500 Internal Server Error` |
| Low (confidence: High) | A Server Error response code was returned | CWE-388 | Same SQLi payload |
| Low (confidence: Medium) | X-Content-Type-Options Header Missing | CWE-693 | 4 endpoints |
| Low (confidence: Medium) | Cross-Origin-Resource-Policy Header Missing or Invalid | CWE-693 | 4 endpoints |

The standout result: **ZAP's active scanner independently rediscovered
the [SQL Injection](security/sql-injection.md) vulnerability** — not by
reading `product_repository.py` like Semgrep did, but purely by sending a
single quote (`'`) as the `search` parameter and observing the resulting
`500`. This is a genuinely different, complementary confirmation
mechanism from SAST: it demonstrates the flaw is not just
*theoretically* dangerous-looking code, but an *actually* triggerable
fault from an unauthenticated, black-box HTTP request — real proof of
exploitability, which static analysis alone can never fully provide.

ZAP did **not** find any of the other five introduced vulnerabilities in
this pass:

| Vulnerability | Why this unauthenticated scan misses it |
|---|---|
| [BOLA](security/bola.md) | Requires two distinct authenticated identities (a victim's order and an attacker's token) to demonstrate cross-account access. A scan with zero credentials can never reach an owned resource to compare against. |
| [SSRF](security/ssrf.md) | The vulnerable endpoint (`POST /products/{id}/image-preview`) is admin-only; without a valid admin JWT, ZAP never gets past the `403`. |
| [Path Traversal](security/path-traversal.md) | The receipt-download endpoint requires authentication; same gap as above. |
| [Mass Assignment](security/mass-assignment.md) | `PUT /users/me` requires an authenticated user, and even if reached, "did the response's `role` field change to `admin`" is a semantic check ZAP's generic scan rules have no concept of — it isn't a payload/response-shape vulnerability class ZAP looks for. |
| [Weak Password Policy](security/weak-password-policy.md) / [Missing Rate Limit](security/missing-login-rate-limit.md) | ZAP's active scanner injects attack payloads (SQLi, XSS, path traversal strings, etc.) into parameters; it has no built-in rule for "try registering with a 1-character password" or "hammer `/auth/login` and check whether it ever throttles" — those require purpose-built scripts, not the default rule set. |

**Takeaway**: this run is the clearest demonstration yet in this pipeline
of *why layered scanning matters* — an unauthenticated DAST pass
independently confirmed the one vulnerability reachable without
credentials (proving real, live exploitability, not just suspicious
code), while the five vulnerabilities gated behind authentication or
business-logic understanding remain invisible to it, exactly as they
were to Semgrep and Trivy. Adding authenticated scanning (a ZAP context +
auth script that logs in before scanning) is a natural next iteration,
deliberately left out of this first DAST phase to keep it to one
well-understood capability at a time.
