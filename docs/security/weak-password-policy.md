# Weak Password Policy

## Remediation Status

**FIXED** on branch `fix/security-vulnerabilities`
(`app/schemas/user.py` — `UserCreate`/`UserUpdate`) by raising the
minimum length to 12 and adding a validator requiring both a letter and a
digit — the mitigation described below, applied as written. A password
that is merely long (e.g. all-letters or all-digits) is still rejected,
not just a short one. Regression coverage:
`tests/security/test_weak_password_policy.py`.

## Description

The registration and profile-password-change endpoints accept any
non-empty password up to 128 characters, with no enforced minimum length
and no complexity requirements (no check for a mix of letters, digits, or
symbols). Passwords are still hashed with bcrypt before storage — this is
not a plaintext-storage issue — but the application places no meaningful
barrier against users choosing trivially guessable passwords such as `"1"`,
`"a"`, or `"password"`, making accounts far easier to compromise through
credential stuffing, dictionary attacks, or simple guessing.

## Affected Endpoint

```
POST /api/v1/auth/register
Body: {"email": "...", "full_name": "...", "password": "1"}

PUT /api/v1/users/me
Body: {"password": "1"}
```

- Schema: [app/schemas/user.py](../../app/schemas/user.py) — `UserCreate.password`,
  `UserUpdate.password`

## OWASP Classification

- **OWASP Top 10 (2021): A07:2021 — Identification and Authentication
  Failures**
- **OWASP API Security Top 10 (2023): API2:2023 — Broken Authentication**

## CWE

- **CWE-521**: Weak Password Requirements

## Attack Scenario

1. An attacker (or an unwitting legitimate user) registers an account with
   `password: "1"`. The API accepts it without complaint.
2. Because there is no minimum length or complexity requirement, a large
   fraction of accounts in a real deployment would end up with passwords
   from common breach lists or trivial patterns.
3. An attacker running a credential-stuffing or small dictionary attack
   against `POST /api/v1/auth/login` (itself not rate-limited — see
   [missing-login-rate-limit.md](missing-login-rate-limit.md)) has a
   significantly higher success rate than against a service that enforces
   a real minimum length and complexity.

## Vulnerable Behavior

```python
# app/schemas/user.py
class UserCreate(UserBase):
    password: str = Field(min_length=1, max_length=128)
```

`min_length=1` accepts essentially any non-empty string; there is no
validator checking for digits, uppercase/lowercase mixing, symbols, or
membership in a list of commonly-breached passwords.

## Reproduction

```bash
BASE=http://localhost:8000/api/v1

# A single-character password is accepted
curl -s -X POST $BASE/auth/register -H "Content-Type: application/json" \
  -d '{"email":"weakpass@lab.com","full_name":"Weak Pass","password":"1"}'
# -> HTTP 201, account created

# Login with that trivial password succeeds
curl -s -X POST $BASE/auth/login -d "username=weakpass@lab.com&password=1"
# -> HTTP 200, a valid access token
```

Automated reproduction: `tests/security/test_weak_password_policy.py`.

## Expected Secure Behavior

- Registration and password changes should reject passwords shorter than
  a reasonable minimum (commonly 12+ characters, per current OWASP/NIST
  guidance which favors length over forced complexity rules).
- Ideally, also reject passwords found in common breach/wordlist
  databases (e.g., via a Have I Been Pwned range-query style check).

## Mitigation

```python
import re

class UserCreate(UserBase):
    password: str = Field(min_length=12, max_length=128)

    @field_validator("password")
    @classmethod
    def password_must_be_reasonably_strong(cls, value: str) -> str:
        if not re.search(r"[A-Za-z]", value) or not re.search(r"\d", value):
            raise ValueError("Password must contain both letters and digits")
        return value
```

Additional defense in depth:

- Prefer NIST SP 800-63B guidance: prioritize length (e.g., 12+ chars)
  over forced complexity rules that push users toward predictable
  patterns like `Password1!`.
- Check new passwords against a breached-password list before accepting
  them.
- Apply the same policy consistently everywhere a password is set —
  registration, profile password change, and any future admin-reset flow.
