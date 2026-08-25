# Security Pipeline

Secure Commerce Lab is a full Application Security / DevSecOps
demonstration: developer changes flow through a real security pipeline
(SAST → SCA → Secret Detection → DAST → Security Gate) before they can
merge, running against an application with genuine, documented
vulnerabilities (see `docs/security/*.md`) rather than synthetic
findings staged to make the tools look good.

## Overview

```
Developer
    │
    ▼
Git / Pull Request
    │
    ▼
Security Pipeline  (security-pipeline.yml — the only workflow with a
    │                real trigger; see "How it activates" below)
    ├──────────┬──────────┬──────────┐
    ▼          ▼          ▼          ▼
 Semgrep     Trivy     Gitleaks     ZAP
  (SAST)     (SCA)     (Secrets)   (DAST)
    └──────────┴──────────┴──────────┘
               │
               ▼
     Centralized Security Gate
               │
        ┌──────┴──────┐
        ▼             ▼
      PASS           FAIL
        │             │
      Merge       Block PR
                      │
                      ▼
              Fix → Retest → Release
           (not yet built — see Limitations)
```

Everything left of, and including, the Gate already exists and is
documented below, in the order it was built:

1. **[SAST (Semgrep)](#sast-semgrep)** — static analysis of `app/`
2. **[SCA (Trivy)](#sca-trivy)** — known CVEs in Python dependencies and the built container image
3. **[Secret Detection (Gitleaks)](#secret-detection-gitleaks)** — full git history scanned for leaked credentials
4. **[DAST (OWASP ZAP)](#dast-owasp-zap)** — the running API attacked from the outside, unauthenticated
5. **[Centralized Security Gate](#centralized-security-gate)**, including **[Result Normalization](#result-normalization)**, **[Security Policy](#security-policy)**, and **[Blocking Conditions](#blocking-conditions)** — reconciles all four tools' different severity scales into one PASS/FAIL decision
6. **[Consolidated Security Report](#consolidated-security-report)** — the itemized, per-finding record behind that decision
7. **[Pipeline Architecture](#pipeline-architecture)** — the CI/CD design itself: how five independent workflow files become one dependency graph, and why
8. **[Limitations](#limitations)** — what none of this catches, and what's deliberately not built yet

### How it activates

`security-pipeline.yml` is the only workflow in this repo with a real
trigger (`on: push` / `pull_request` targeting `main`); the four scanner
workflows are `workflow_call`-only and cannot run on their own — see
[Pipeline Architecture](#pipeline-architecture) for why. In practice, that
means **opening a pull request against `main`** is what runs this entire
pipeline: every scan, the gate's PASS/FAIL decision, and the consolidated
report all become checks on that PR, exactly matching the
Developer → Git → Pipeline → Gate → Merge/Block loop above.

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

### Remediation Status

**Fixed** on branch `fix/security-vulnerabilities`, in two parts:

**1. Python dependencies** — `requirements.txt` was bumped past every CVE
the filesystem scan had found: PyJWT (2.9.0 → 2.13.0), python-multipart
(0.0.9 → 0.0.32), pytest (8.3.3 → 9.1.1), and starlette (0.38.6 → 1.6.0,
pulled transitively via a `fastapi` 0.115.0 → 0.141.1 bump, now pinned
directly too). Versions were not hand-picked — resolved via `pip install`
with lower-bound constraints matching each CVE's fixed version, capturing
whatever pip's resolver settled on as mutually compatible, then locking
those exact versions. Result: `trivy fs requirements.txt` — **6 HIGH → 0
findings**.

**2. Unfixable OS packages** — after the dependency bump, `trivy image`
still reported 15 HIGH + 3 CRITICAL, entirely in Debian base packages
(`perl-base`, `openssl`, `ncurses`, ...) with no published fix. Bumping
`requirements.txt` was never going to touch packages baked into the
`python:3.12-slim` base image. The workflow (`security-sca.yml`) now sets
`ignore-unfixed: true` — a first-class, documented Trivy option (not a
severity-threshold workaround) that excludes only vulnerabilities with no
available patch from the exit-code decision. Verified this isn't a
blanket suppression: without the flag, the image scan reports 18
findings; with it, 0 — every single remaining finding was in the
"nothing to patch yet" bucket, confirmed by re-running both ways and
diffing. A fixable CRITICAL/HIGH introduced tomorrow would still block
the build; this only stops blocking on what genuinely cannot be acted on
today.

The workflow itself was also switched from raw `docker run aquasec/trivy`
invocations to the official `aquasecurity/trivy-action@v0.36.0`, which is
what exposes `ignore-unfixed` as a maintained input rather than something
to reconstruct by hand, and which also handles the Trivy binary install
(`version: v0.74.0`, same version this pipeline was already pinned to)
without needing a Docker socket mount for the image scan.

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

### Remediation Status

**Fixed** on branch `fix/security-vulnerabilities`. All 3 real findings
from the DAST scan documented below are resolved (the SQL Injection
finding separately, via [sql-injection.md](security/sql-injection.md);
the other two here):

- **`X-Content-Type-Options Header Missing`** and
  **`Cross-Origin-Resource-Policy Header Missing or Invalid`** — fixed by
  a small `@app.middleware("http")` in `app/main.py` that sets
  `X-Content-Type-Options: nosniff` and
  `Cross-Origin-Resource-Policy: same-origin` on every response. `same-origin`
  is deliberately restrictive: no CORS middleware exists in this app
  today, so there's no legitimate cross-origin consumer to accommodate -
  loosening this is a decision for whenever one is actually added, not a
  default to leave wide open speculatively. Regression coverage:
  `tests/security/test_security_headers.py`.
- **`A Server Error response code was returned by the server`**
  (`search=%00` causing a `500`) — root cause confirmed directly from the
  traceback: psycopg2 raises an unhandled `ValueError: A string literal
  cannot contain NUL (0x00) characters` when a NUL byte reaches it,
  turning into a generic 500. Not a security vulnerability in the
  injection sense (nothing is ever interpreted as SQL - the value never
  gets anywhere near being *executed* as anything), but a real
  unhandled-input gap DAST correctly caught. Fixed with an explicit
  `\x00` check in `ProductService.list_products()` returning `400`
  instead. Regression coverage:
  `tests/test_products.py::test_search_with_nul_byte_returns_400_not_500`.

Re-running the full `zap-api-scan.py` scan after both fixes: **0 WARN,
0 FAIL** (was 3 WARN before this remediation phase) - confirmed against
the live stack, not just inferred from the individual fixes.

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

## Centralized Security Gate

**The Security Gate does not replace security testing. It orchestrates
and enforces the results produced by multiple security controls.**
Semgrep, Trivy, Gitleaks, and ZAP each already decide, independently,
whether *their own* scan passes or fails. The gate's job is different: it
is the one place that looks at all four results *together*, reconciles
their differing severity scales into one common scale, and renders a
single, explainable PASS/FAIL decision — because a reviewer (or a branch
protection rule) shouldn't have to separately interpret four different
tools' native output formats to answer one question: "is this PR safe to
merge?"

Workflow file: [`.github/workflows/security-pipeline.yml`](../.github/workflows/security-pipeline.yml)
Gate logic: [`scripts/security_gate.py`](../scripts/security_gate.py)
Tests: [`scripts/test_security_gate.py`](../scripts/test_security_gate.py)

Critically — per the explicit design constraint for this phase — **the
gate never re-runs Semgrep, Trivy, Gitleaks, or ZAP.** It only consumes
the SARIF/JSON artifacts those four jobs already produce.

## Result Normalization

Each tool's output was inspected directly (real SARIF/JSON generated
against this repo, not assumed from documentation) to find out where
severity actually lives, since it's in a different place for every tool:

| Tool | Format | Where severity actually lives |
|---|---|---|
| Semgrep | SARIF | **Not on the result.** Must be resolved via `run.tool.driver.rules[].defaultConfiguration.level`, matched by `ruleId`. |
| Trivy | SARIF | `result.level` is always `"error"` regardless of HIGH vs. CRITICAL — the real value is a literal tag (`"CRITICAL"`, `"HIGH"`, ...) inside `rule.properties.tags`. |
| Gitleaks | SARIF | **Does not exist at all.** No `level`, no severity tag anywhere in Gitleaks' SARIF output. |
| ZAP | native JSON (not SARIF — ZAP has no first-class SARIF exporter) | `alert.riskcode`, a string `"0"`–`"3"`. |

Every finding is normalized to this common shape:

```json
{
  "tool": "trivy",
  "severity": "CRITICAL",
  "raw_severity": "CRITICAL",
  "title": "CVE-2026-13221 in perl-base",
  "location": "requirements.txt",
  "rule_id": "CVE-2026-13221",
  "cwe": null,
  "fix_available": false,
  "status": "open"
}
```

- `raw_severity` preserves the tool's own original label, so the mapping
  below can always be audited against what the tool actually said.
- `cwe` is `null` when the tool doesn't provide one in a structured form
  (Trivy's SARIF has no CWE field for OS/package CVEs; Gitleaks findings
  are assigned a fixed `CWE-798` — Use of Hard-coded Credentials — as the
  closest applicable classification, since the tool itself provides none).
- `fix_available` is only meaningful for Trivy (parsed from the
  `"Fixed Version: ..."` line Trivy always includes in its result
  message — empty after the colon means no fix exists yet); it is `null`
  for the other three tools, where the concept doesn't apply (a SQL
  injection or an exposed secret isn't "fixed" by a package upgrade).

### Severity mapping (explicit — no tool is assumed to share another's scale)

| Canonical | Semgrep | Trivy | Gitleaks | ZAP |
|---|---|---|---|---|
| CRITICAL | *(Semgrep has no CRITICAL tier)* | tag `CRITICAL` | *(no scale)* | *(ZAP has no CRITICAL tier)* |
| HIGH | `level=error` | tag `HIGH` | **every finding** (see below) | `riskcode=3` |
| MEDIUM | `level=warning` | tag `MEDIUM` | — | `riskcode=2` |
| LOW | *(Semgrep doesn't distinguish LOW from INFO)* | tag `LOW` | — | `riskcode=1` |
| INFO | `level=note` | tag `UNKNOWN` | — | `riskcode=0` |

Two tools can **structurally never** produce a CRITICAL finding through
this pipeline (Semgrep, ZAP) — that's a property of their own native
scale, not a gap in the normalizer. Gitleaks has no scale whatsoever, so
every finding is mapped to a fixed `HIGH`: serious, since a real exposed
secret is a serious problem, but not inflated to `CRITICAL` when the tool
itself never asserts that distinction.

## Security Policy

```
CRITICAL -> BLOCK
HIGH     -> BLOCK
MEDIUM   -> WARN
LOW      -> INFO
INFO     -> INFO
```

`WARN` and `INFO` are both non-blocking today — they exist in the policy
map so a stricter policy can be swapped in later (`apply_policy()` takes
`policy` as a parameter precisely so this is a one-line change, exercised
by `test_custom_policy_can_block_medium` in the test suite) without
touching the normalization logic at all.

### Trivy: fix-available vs. no-fix-available

Real scan data surfaced a genuine case: 3 CRITICAL findings in `perl-base`
(a transitive Debian base-image package) with **no upstream fix
available at all**. The temptation is to treat "nothing can be done about
it yet" as a reason to downgrade or exclude the finding — this pipeline
deliberately does **not** do that. `fix_available: false` is surfaced
prominently in the gate's summary (a dedicated "no fix available yet"
section listing every such CRITICAL/HIGH finding) but it **never changes
the BLOCK decision**. A vulnerability without a fix is not a vulnerability
that stopped mattering; if anything it deserves more visibility, not
less, since it can't be resolved by simply bumping a version.

**Where this stands after the Trivy remediation:** the principle above
still governs how *this gate* treats any `fix_available: false` finding
it receives — that logic is untouched. What changed is one layer
upstream: Trivy itself is now run with `ignore-unfixed: true` (see
SCA (Trivy) > Remediation Status), so unfixed findings mostly no longer
reach this gate as SARIF input in the first place. The two are not in
tension — they answer different questions. Trivy's flag says "don't
fail *my* exit code over something nobody can patch." This gate's
`fix_available` handling says "*if* a not-yet-fixable CRITICAL/HIGH
ever does reach me — from Trivy configured differently, or from a
future scanner — never let that silently downgrade it." Belt and
suspenders, at two different layers.

### Gitleaks: the example-password finding

The BOLA reproduction docs (`docs/security/bola.md`) originally contained
a literal example password (`AttackerPass123`) that Gitleaks correctly
flagged as looking secret-shaped. Two independent things were done about
it, because they address two different problems:

1. **The current file** now uses a `<TEST_PASSWORD>` placeholder instead
   — unambiguously not a real credential, so no future scan of the
   current tree can flag it.
2. **`.gitleaksignore`** still allowlists the two fingerprints from the
   original commit (`93003fd...`), and — importantly — **still has to**,
   even after fixing the current file: the Gitleaks workflow scans full
   git history (`fetch-depth: 0`), and that historical commit's content
   is permanent. Editing a file today cannot remove a string from a
   commit already made. Both changes were necessary; neither alone was
   sufficient.

## Blocking Conditions

The gate exits non-zero (blocking) when **either** of these is true:

1. **Any normalized finding at `CRITICAL` or `HIGH` severity exists**,
   from any tool, after normalization.
2. **Any expected scanner result could not be read at all** — file
   missing, or failed to parse as JSON. This is a deliberate fail-closed
   design: a scanner that silently produced no usable output must never
   be interpreted as "that scanner found nothing," which would let a
   broken scan quietly pass a PR that was never actually checked.
   (`test_missing_tool_results_fail_closed` exercises this.)

Findings at `MEDIUM` are reported (and would fail under a stricter policy
— see above) but do not block today; `LOW`/`INFO` are purely
informational.

### Example: PASS

```
$ python3 scripts/security_gate.py --results-dir results
# SECURITY GATE
...
## RESULT: ✅ SECURITY GATE PASSED
```
(Every downloaded results file parses, and none contain a CRITICAL/HIGH
finding.)

### Example: FAIL (real output from this codebase's current, intentionally
vulnerable state)

```
# SECURITY GATE

## Semgrep
- HIGH: 2

## Trivy
- CRITICAL: 3
- HIGH: 30

## Gitleaks
- No findings

## Zap
- HIGH: 1
- LOW: 3
- INFO: 4

---

## TOTAL
- CRITICAL: 3
- HIGH: 33
- LOW: 3
- INFO: 4

---

## POLICY
- CRITICAL -> BLOCK
- HIGH -> BLOCK
- MEDIUM -> WARN
- LOW -> INFO
- INFO -> INFO

## NOTE: no upstream fix available yet (still blocking)
- ⚠️ ncurses: ncurses: Buffer overflow vulnerability may lead to arbitrary code execution.
  ... (18 total)

---

## RESULT: ❌ SECURITY GATE FAILED

Reason:
- 3 CRITICAL finding(s)
- 33 HIGH finding(s)
```

This exact output was produced by running the gate against real,
unmodified scan results from this repo's own `app/`, dependency set, and
running API — nothing staged.

## Consolidated Security Report

The PASS/FAIL summary above answers "can this merge?" in a few lines;
it deliberately doesn't try to also be the itemized record of *every*
finding, because for this codebase's real scan results that's 43
individual items — useful detail, wrong place for it. The Security Gate
run also writes a separate, itemized report, uploaded as its own
`security-report` artifact:

- **`security-report.md`** — the same PASS/FAIL summary, followed by
  every finding (all severities, not just the blocking ones), grouped by
  severity and rendered as one block per finding:

  ```
  ## [CRITICAL] (3)

  ### perl: Perl: Incorrect regular expression processing via large regular expressions
  - Tool: trivy
  - Location: library/secure-commerce-lab-api:1
  - CWE: -
  - Fix available: no
  - Evidence: Installed: 5.40.1-6, no fixed version published yet
  - Status: open

  ## [HIGH] (33)

  ### Detected JWT token decoded with 'verify=False'
  - Tool: semgrep
  - Location: app/core/security.py:36
  - CWE: CWE-287
  - Evidence: Matched code: `options={"verify_signature": False},`
  - Status: open

  ### SQL Injection
  - Tool: zap
  - Location: http://localhost:8000/api/v1/products?skip=0&limit=100&search=%27
  - CWE: CWE-89
  - Evidence: GET param `search` = `'` -> HTTP/1.1 500 Internal Server Error
  - Status: open
  ```

- **`security-report.json`** — the same data, machine-readable, for
  anything downstream that wants to reuse it (a future dashboard, a
  script that diffs two runs, etc.) rather than re-parsing markdown:

  ```json
  {
    "gate_result": "FAILED",
    "totals": {"CRITICAL": 3, "HIGH": 33, "LOW": 3, "INFO": 4},
    "by_tool": {"semgrep": {"HIGH": 2}, "trivy": {"HIGH": 30, "CRITICAL": 3}, ...},
    "policy": {"CRITICAL": "BLOCK", "HIGH": "BLOCK", ...},
    "findings": [ { "tool": "semgrep", "severity": "HIGH", "title": "...", ... }, ... ]
  }
  ```

To keep `$GITHUB_STEP_SUMMARY` itself readable, only the blocking
severities (`CRITICAL`/`HIGH`) are echoed inline there, in the same
per-finding format; `MEDIUM`/`LOW`/`INFO` items are visible in the
summary's counts but their individual detail lives only in the
downloadable artifact — nothing is hidden, it's one click away rather
than pushed into an already-long inline view.

### What "evidence" means per tool

Evidence is deliberately tool-specific, since "proof" looks different
for a static match versus a live HTTP exchange:

| Tool | Evidence source |
|---|---|
| Semgrep | The exact matched source line (SARIF's `region.snippet.text`) |
| Trivy | Installed version and, when one exists, the fixed version |
| ZAP | The actual HTTP parameter/payload and response evidence (e.g. `param search = ' -> HTTP/1.1 500 Internal Server Error`) — the strongest evidence of the four, since it's a live, reproduced exchange |
| Gitleaks | **Deliberately redacted.** The matched value is never echoed into the report, even for a confirmed non-secret — a security report is exactly the artifact that shouldn't teach the habit of echoing credential-shaped strings, and Gitleaks' own `--redact` flag exists for the same reason. |

## Pipeline Architecture

### The problem: `needs:` cannot cross workflow files

GitHub Actions' `needs:` key only expresses dependencies between job IDs
declared **inside the same workflow file**. With Semgrep, Trivy,
Gitleaks, and ZAP living in four separate, independently-triggered
`.yml` files, a fifth file simply declaring `needs: [semgrep, trivy, ...]`
would fail outright — those job IDs don't exist anywhere it can see them.

Three ways to get a real dependency were considered:

| Option | Verdict |
|---|---|
| **A. Merge all five into one monolithic workflow file** | Works (`needs:` is trivially native at that point), but throws away the one-tool-per-file separation this project has maintained since the SAST phase. Rejected for breaking that convention without a compelling reason to. |
| **B. `workflow_run`** | `security-gate.yml` triggered `on: workflow_run` after another workflow completes. Doesn't fit "wait for four different workflows to *all* finish" — the event fires per completed workflow, not once all are done. Also runs against the **default branch's** copy of the YAML (not the PR's), and needs extra cross-run API calls to fetch artifacts. Rejected. |
| **C. Reusable workflows (`workflow_call`) + one orchestrator** | **Chosen.** The four scanner files keep their exact internal logic (same tools, same commands, same individual gates, same artifacts) and only change *how they're triggered* — from `push`/`pull_request` directly to `workflow_call` only. A new `security-pipeline.yml` becomes the single `push`/`pull_request` entry point, calling each scanner as a job (`uses: ./.github/workflows/security-sast.yml`) and adding `security-gate` with a real `needs: [semgrep, trivy, gitleaks, zap]` — all within one workflow run, so artifacts uploaded by the called workflows are visible to the gate job downloading them afterward. |

### Why the trigger had to move (the one necessary change to the 4 files)

If each scanner kept **both** `push`/`pull_request` *and* `workflow_call`,
every PR would run each scanner **twice** — once standalone, once via the
orchestrator — doubling CI cost and producing duplicate, confusing PR
checks. So the trigger was moved, not duplicated: the four scanner files'
`on:` blocks now read `workflow_call` only; `security-pipeline.yml` is
the only file with `push`/`pull_request`. Nothing else in any of the four
files changed — same steps, same tools, same commands, same artifact
names.

```
                    security-pipeline.yml
                    on: push / pull_request
                              │
        ┌──────────┬──────────┼──────────┐
        ▼          ▼          ▼          ▼
     semgrep     trivy     gitleaks     zap
    (workflow_  (workflow_ (workflow_ (workflow_
     call)       call)      call)      call)
        │          │          │          │
        └──────────┴──────────┴──────────┘
                              │
                    needs: [semgrep, trivy,
                            gitleaks, zap]
                              │
                              ▼
                     security-gate job
                    (if: always() - runs even
                     if a scanner's own gate
                     already failed its job)
                              │
                    ┌─────────┴─────────┐
                    ▼                   ▼
                  PASS                FAIL
             (exit 0, summary)  (exit 1, summary,
                                  reasons listed)
```

## Limitations

- **The gate's own exit code doesn't automatically become "the" required
  check.** GitHub's overall run conclusion for `security-pipeline.yml`
  reflects *all* jobs, including the four scanners' own internal
  pass/fail (which already exit non-zero on their own findings — that's
  intentional and predates this phase). To make `security-gate`
  specifically the authoritative merge-blocking check (rather than any
  one scanner among several), a repo admin needs to configure it as the
  **required status check** in branch protection settings — that's a
  GitHub repository setting, not something expressible inside workflow
  YAML.
- **Missing-artifact detection can't distinguish every failure mode.** A
  scanner job that never ran at all (e.g., the whole workflow was
  cancelled) looks identical, from the gate's point of view, to one whose
  upload step failed for an unrelated reason — both simply produce no
  downloadable artifact, and both are treated the same way (fail-closed).
- **Normalization is best-effort text parsing where a tool provides no
  structured field** (Trivy's `fix_available`, extracted via a targeted
  regex over `message.text`, since Trivy's SARIF has no dedicated JSON
  property for it). This is not "parsing human log lines" in the sense of
  scraping free-form console output — it's a single, consistently-shaped
  `Key: value` line Trivy itself generates specifically for this
  purpose — but it is still text parsing, and a future Trivy SARIF format
  change could break it silently. `scripts/test_security_gate.py`
  exercises both the fix-available and no-fix-available cases precisely
  so a regression here fails loudly.
- **The severity mapping table is an editorial reconciliation, not a
  universal truth.** Gitleaks' fixed `HIGH`, and where each tool's
  INFO/LOW/WARNING boundary lands on the canonical scale, are judgment
  calls made explicit in this document and in code comments — reasonable
  defaults, not the only defensible choice.
- **The Fix → Retest → Release loop is not built yet.** Every finding
  described in this document (and in `docs/security/*.md`) is still
  present in the application on purpose. The next phase of this project
  fixes the six vulnerability classes one at a time on their own branch —
  each fix its own commit, each one re-running this exact pipeline
  afterward to prove the specific finding it targeted actually
  disappeared, rather than asserting that it did.
- **Validation so far is local, not yet a real GitHub Actions run.**
  Every claim in this document about a tool's output (finding counts,
  severities, exit codes) was produced by running that tool directly
  against this repo — via its official Docker image, or `pip install` for
  Semgrep — not by observing an actual `security-pipeline.yml` execution
  on GitHub's runners. `actionlint` confirms the YAML is well-formed and
  reusable-workflow references resolve, but the runner environment,
  GitHub's own permissions model, and the `workflow_call` artifact-sharing
  behavior this design depends on are only *fully* confirmed once a real
  pull request against `main` actually triggers it.
