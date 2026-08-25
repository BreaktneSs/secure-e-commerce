# JWT Security Weakness: Signature Verification Disabled

## Remediation Status

**FIXED** on branch `fix/security-vulnerabilities`
(`app/core/security.py::decode_access_token()`) by removing the
`options={"verify_signature": False}` override — the mitigation
described below, applied exactly as written. PyJWT's default behavior
verifies both the signature and `exp` again. `app/api/deps.py::get_current_user()`
needed no change: it already caught `jwt.InvalidTokenError`, the base
class both `InvalidSignatureError` and `ExpiredSignatureError` inherit
from. Regression coverage: `tests/security/test_jwt_weakness.py`,
including a case that isolates expiration checking specifically (a token
signed with the real `SECRET_KEY` but an expired `exp`), separate from
the forged-signature cases.

## Description

Access tokens are decoded with
`jwt.decode(token, settings.SECRET_KEY, algorithms=[settings.ALGORITHM],
options={"verify_signature": False})`. Setting `verify_signature: False`
makes PyJWT skip signature verification entirely — the `SECRET_KEY`
argument is effectively ignored — **and, per PyJWT's own documented
behavior, also disables expiration (`exp`) and other claim checks unless
they are explicitly re-enabled**. In practice this means the server
accepts any syntactically-valid JWT: one signed with a completely
different, attacker-chosen key, one that has already expired, or one with
no signature at all. This is a very common real-world misconfiguration —
`verify_signature: False` is legitimate for *inspecting* a token's claims
during debugging, but becomes a full authentication bypass if it is ever
left in the code path that actually authenticates requests.

Critically, `get_current_admin_user()` re-checks the caller's role
**from the database**, not from the JWT's `role` claim — so forging the
`role` field in the token payload has no direct effect. The real impact
is broader: an attacker can impersonate *any existing user by numeric
id*, and if that user happens to be an admin, the attacker inherits full
admin access too. (Earlier revisions of this document noted this could be
chained with the [mass assignment](mass-assignment.md) bug to reach an
admin account; that bug is now fixed, but the point stands for any
legitimately-provisioned admin account.)

## Affected Endpoint

Every endpoint that depends on `get_current_user` / `get_current_admin_user`
is affected, since the weakness is in shared token verification, not any
single route:

```
app/core/security.py -> decode_access_token()
app/api/deps.py       -> get_current_user() (calls decode_access_token)
```

Concretely reachable via, e.g., `GET /api/v1/users/me`,
`GET /api/v1/admin/users`, or any other authenticated route, using a
forged `Authorization: Bearer <forged-token>` header.

## OWASP Classification

- **OWASP Top 10 (2021): A02:2021 — Cryptographic Failures** (a signature
  that is supposed to guarantee integrity/authenticity is not actually
  verified)
- **OWASP API Security Top 10 (2023): API2:2023 — Broken Authentication**

## CWE

- **CWE-347**: Improper Verification of Cryptographic Signature
- Related: **CWE-345**: Insufficient Verification of Data Authenticity

## Attack Scenario

1. A victim's numeric user id becomes known or guessable to an attacker —
   trivial in this lab, since ids are sequential integers (see
   [bola.md](bola.md)).
2. The attacker builds their own JWT using any JWT library and *any*
   secret of their choosing (they do not need — and never see —
   `SECRET_KEY`): a payload `{"sub": "<victim_id>", "role": "admin"}`,
   signed with, say, the string `"whatever"`.
3. The attacker sends this token as `Authorization: Bearer <forged
   token>` to any authenticated endpoint, e.g. `GET /api/v1/users/me`.
4. `decode_access_token()` never checks the signature at all (`
   verify_signature: False`), so the forged token is decoded successfully
   regardless of which key signed it.
5. `get_current_user()` looks up the user by `sub` and returns it — the
   attacker is now authenticated as the victim, with zero credentials.
6. If the victim's id belongs to an admin account, the attacker also
   passes `get_current_admin_user()` (which checks the *database* role of
   that now-impersonated user), reaching every admin-only endpoint. As a
   bonus for the attacker, an `exp` claim in the past would also be
   silently ignored, so even a genuinely stolen-but-expired token would
   still work.

## Vulnerable Behavior

```python
# app/core/security.py
def decode_access_token(token: str) -> dict:
    return jwt.decode(
        token,
        settings.SECRET_KEY,
        algorithms=[settings.ALGORITHM],
        options={"verify_signature": False},
    )
```

## Reproduction

```python
import jwt

# The attacker never sees SECRET_KEY and never calls /auth/login - any
# key at all works here, since the server never checks it.
forged_token = jwt.encode({"sub": "1", "role": "admin"}, key="attacker-does-not-know-real-secret", algorithm="HS256")
```

```bash
BASE=http://localhost:8000/api/v1
FORGED="<forged_token from the snippet above>"

curl -s $BASE/users/me -H "Authorization: Bearer $FORGED"
# -> HTTP 200 with user id 1's profile, despite no valid credentials
# ever being presented and the token being signed with a made-up key.
```

Automated reproduction: `tests/security/test_jwt_weakness.py`.

## Expected Secure Behavior

- A token must always be verified against the server's actual
  `SECRET_KEY`; a token signed with any other key must be rejected with
  `401 Unauthorized`.
- An expired token must always be rejected, regardless of any other
  configuration.

## Mitigation

```python
def decode_access_token(token: str) -> dict:
    return jwt.decode(token, settings.SECRET_KEY, algorithms=[settings.ALGORITHM])
```

Simply removing the `options={"verify_signature": False}` override closes
this specific hole — PyJWT verifies the signature (and `exp`) by default.
More broadly:

- Never ship `verify_signature: False` (or any `verify_*: False` option)
  in a code path that authenticates requests; reserve it, if ever needed,
  for clearly-separated debugging/inspection tooling that has no bearing
  on authorization.
- Pin `algorithms` to a single, explicit value — never derive the
  expected algorithm from the token's own header, which is what enables
  the related `"none"`-algorithm and RS256→HS256 key-confusion attacks.
- Treat the JWT's own claims (like a `role` field) as advisory at best;
  this lab's `get_current_admin_user()` already does the right thing by
  re-checking authorization state from the database rather than trusting
  the token — keep that pattern for any future claims-based shortcuts.
- Add a regression test asserting that a token signed with the wrong key,
  and a token with an expired `exp`, are both always rejected, so this
  class of bug cannot silently reappear.
