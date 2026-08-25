# Security Pipeline

Secure Commerce Lab is being built into a full Application Security /
DevSecOps demonstration: developer changes flow through a security
pipeline (SAST → SCA → Secret Detection → DAST → Security Gate) before
they can merge. This document is written incrementally, one tool per
phase, alongside the corresponding `.github/workflows/*.yml` file. It
currently covers **only SAST (Semgrep)** — the first phase implemented.

## SAST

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

## Semgrep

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

## Configuration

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

## Pipeline execution

The workflow (`security-sast.yml`) runs on:

- every `push` to `main`
- every `pull_request` targeting `main`

## Security Gate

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

## Limitations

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
which is exactly why this pipeline plans to add Trivy, Gitleaks, and
OWASP ZAP in later phases rather than relying on SAST alone.
