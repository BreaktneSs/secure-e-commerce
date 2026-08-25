# Missing Rate Limiting on Login

## Remediation Status

**FIXED** on branch `fix/security-vulnerabilities`
(`app/services/auth_service.py::AuthService.authenticate()`) by adding
per-account lockout: `User.failed_login_attempts` and `User.locked_until`
(new columns, migration `0002_add_login_lockout_columns.py`) track
failures, and after `MAX_FAILED_LOGIN_ATTEMPTS` (5) the account is locked
for `LOGIN_LOCKOUT_MINUTES` (15) — matching the mitigation's "N attempts
per account per window" recommendation. The error message is identical
in every failure case (wrong password, locked account, unknown email),
preserving the existing property that responses never disclose which
case occurred. Regression coverage:
`tests/security/test_missing_login_rate_limit.py`.

**Deliberate trade-off, not fully solved:** this is per-account lockout,
not per-IP rate limiting. An attacker who knows a victim's email can
still weaponize this as a denial-of-service against that one account
(intentionally failing 5 logins locks the real user out for 15 minutes).
Combining this with IP-based throttling (so many failures *from the same
source* are slowed down before they can lock out an arbitrary victim)
would close that gap; it's called out here rather than silently ignored,
consistent with this project's practice of documenting what a fix does
and does not cover.

## Description

`POST /api/v1/auth/login` has no throttling, no failed-attempt counter, no
account lockout, and no CAPTCHA or similar challenge. A client can send an
unbounded number of login attempts against any (or every) email address as
fast as the network and server allow, with no penalty or slowdown after
repeated failures. Combined with a [weak password
policy](weak-password-policy.md), this makes credential stuffing and
brute-force password guessing entirely practical.

## Affected Endpoint

```
POST /api/v1/auth/login
```

- Router: [app/api/v1/auth.py](../../app/api/v1/auth.py)
- Underlying logic: [app/services/auth_service.py](../../app/services/auth_service.py) —
  `AuthService.authenticate()` / `AuthService.login()`

## OWASP Classification

- **OWASP Top 10 (2021): A07:2021 — Identification and Authentication
  Failures**
- **OWASP API Security Top 10 (2023): API4:2023 — Unrestricted Resource
  Consumption**

## CWE

- **CWE-307**: Improper Restriction of Excessive Authentication Attempts
- Related: **CWE-799**: Improper Control of Interaction Frequency

## Attack Scenario

1. An attacker picks a target email address (their own throwaway test
   account, or one harvested from another source — registration is
   public, so email existence can also be probed via the distinct
   "duplicate email" response on `/auth/register`).
2. The attacker scripts repeated `POST /api/v1/auth/login` requests
   against that email, trying passwords from a wordlist or a small
   brute-force keyspace.
3. Every attempt returns promptly with `401 Unauthorized` on failure —
   there is no `429 Too Many Requests`, no increasing delay, and no
   lockout after N failures. The attacker can keep guessing indefinitely,
   limited only by their own request rate.
4. If the target's password is weak (see
   [weak-password-policy.md](weak-password-policy.md)) or reused from a
   breached service (credential stuffing), the attack eventually
   succeeds and the attacker obtains a valid JWT for the victim's
   account.

## Vulnerable Behavior

```python
# app/api/v1/auth.py
@router.post("/login", response_model=Token)
def login(form_data: OAuth2PasswordRequestForm = Depends(), db: Session = Depends(get_db)):
    return AuthService(db).login(form_data.username, form_data.password)
```

No dependency, middleware, or counter sits between the request and
`AuthService.login()` — every call is treated identically regardless of
how many prior failed attempts came from the same IP, the same target
account, or the same client.

## Reproduction

```bash
BASE=http://localhost:8000/api/v1

curl -s -X POST $BASE/auth/register -H "Content-Type: application/json" \
  -d '{"email":"bruteforce@lab.com","full_name":"Target","password":"CorrectHorseBattery1"}' > /dev/null

# Fire off many rapid failed login attempts - every single one is
# processed identically, none are throttled or blocked.
for i in $(seq 1 20); do
  curl -s -o /dev/null -w "%{http_code} " \
    -X POST $BASE/auth/login -d "username=bruteforce@lab.com&password=guess$i"
done
echo
# -> twenty "401" responses, no 429, no lockout

# The real password still logs in immediately afterwards - no lockout was ever triggered.
curl -s -o /dev/null -w "%{http_code}\n" \
  -X POST $BASE/auth/login -d "username=bruteforce@lab.com&password=CorrectHorseBattery1"
```

Automated reproduction: `tests/security/test_missing_login_rate_limit.py`.

## Expected Secure Behavior

- After a small number of failed attempts (e.g., 5) against the same
  account and/or from the same source IP within a short window, further
  attempts should be rejected with `429 Too Many Requests` for a cool-down
  period, or the account should be temporarily locked with a clear,
  non-account-enumerating error.
- The lockout/throttle should not itself become a denial-of-service
  vector against a legitimate user's account (e.g., prefer IP+account
  combined limiting, or CAPTCHA after N failures, over an indefinite full
  account lock triggered purely by an attacker's failed guesses).

## Mitigation

- Add rate limiting to the login endpoint (e.g., `slowapi` /
  `fastapi-limiter`) keyed by source IP and/or target account, such as
  "5 attempts per account per 5 minutes."
- Track failed attempts per account (e.g., a `failed_login_attempts` and
  `locked_until` column) and require a cool-down or a second factor after
  repeated failures.
- Return a generic error for both "user not found" and "wrong password"
  (already the case here) so failure responses don't help an attacker
  distinguish valid accounts — keep this property when adding lockout
  logic, too.
- Add monitoring/alerting on abnormal login failure rates as a
  detective control in addition to the preventive one.
