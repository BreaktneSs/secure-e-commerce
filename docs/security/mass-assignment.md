# Mass Assignment / Broken Object Property Level Authorization in Profile Update

## Remediation Status

**FIXED** on branch `fix/security-vulnerabilities` by removing `role`
from `UserUpdate` entirely (`app/schemas/user.py`) and the corresponding
`if data.role is not None` branch in
`UserService.update_profile()` (`app/services/user_service.py`) — the
mitigation described below, applied as written. Role changes remain
possible only through the admin-only `AdminUserUpdate` /
`PATCH /api/v1/admin/users/{id}`, unaffected by this fix. Since `role` is
no longer a declared field at all, Pydantic's default behavior silently
ignores it if a caller still sends it, rather than erroring — the field
simply has no effect. Regression coverage:
`tests/security/test_mass_assignment.py`.

## Description

The self-service profile update endpoint lets a user change their own
`full_name` and `password`. Its request schema also exposes a `role`
field — presumably reused from the admin user-management schema — and the
service layer applies it to the user record with no check that the caller
is actually allowed to change their own role. Any authenticated user can
send `role: "admin"` in a call to their own profile endpoint and be
granted administrator privileges.

## Affected Endpoint

```
PUT /api/v1/users/me
Body: {"role": "admin"}
```

- Router: [app/api/v1/users.py](../../app/api/v1/users.py)
- Vulnerable schema: [app/schemas/user.py](../../app/schemas/user.py) — `UserUpdate`
- Vulnerable logic: [app/services/user_service.py](../../app/services/user_service.py) —
  `UserService.update_profile()`

## OWASP Classification

- **OWASP API Security Top 10 (2023): API3:2023 — Broken Object Property
  Level Authorization** (this category merges what the 2019 edition
  called API6:2019 Mass Assignment with excessive data exposure)
- **OWASP Top 10 (2021): A01:2021 — Broken Access Control**

## CWE

- **CWE-915**: Improperly Controlled Modification of Dynamically-Determined
  Object Attributes

## Attack Scenario

1. An attacker registers a normal account through `POST /api/v1/auth/register`
   — which correctly has no `role` field, so they start out as an ordinary
   `user`.
2. The attacker logs in and calls `PUT /api/v1/users/me` with
   `{"role": "admin"}`.
3. `UserService.update_profile()` sees `data.role` is set and assigns it
   directly to the user record — with no check that only an admin should
   be able to change a `role`.
4. The attacker logs in again (or reuses their existing token until it
   expires); their JWT's `role` claim is now `admin`, and every
   admin-only endpoint (`/admin/*`, product management, viewing all
   orders) is now open to them — a full self-service privilege
   escalation from an unprivileged account.

## Vulnerable Behavior

```python
# app/schemas/user.py
class UserUpdate(BaseModel):
    full_name: str | None = ...
    password: str | None = ...
    role: UserRole | None = None   # should never be here

# app/services/user_service.py
def update_profile(self, user: User, data: UserUpdate) -> User:
    ...
    if data.role is not None:
        user.role = data.role      # no authorization check
    return self.repo.update(user)
```

The self-service schema and the admin-only schema (`AdminUserUpdate`)
should never share a privileged field like `role` without the service
layer enforcing who is allowed to set it.

## Reproduction

```bash
BASE=http://localhost:8000/api/v1

# Register a normal user
curl -s -X POST $BASE/auth/register -H "Content-Type: application/json" \
  -d '{"email":"escalate@lab.com","full_name":"Escalate Me","password":"EscalatePass123"}'

TOKEN=$(curl -s -X POST $BASE/auth/login -d "username=escalate@lab.com&password=EscalatePass123" \
  | python3 -c "import json,sys;print(json.load(sys.stdin)['access_token'])")

# Baseline: this account is a regular user, admin routes are forbidden
curl -s -o /dev/null -w "before: %{http_code}\n" $BASE/admin/users -H "Authorization: Bearer $TOKEN"

# Self-promote via the profile update endpoint
curl -s -X PUT $BASE/users/me -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"role": "admin"}'

# Re-login to mint a token carrying the new role, then re-check
TOKEN=$(curl -s -X POST $BASE/auth/login -d "username=escalate@lab.com&password=EscalatePass123" \
  | python3 -c "import json,sys;print(json.load(sys.stdin)['access_token'])")
curl -s -o /dev/null -w "after: %{http_code}\n" $BASE/admin/users -H "Authorization: Bearer $TOKEN"
# before: 403, after: 200
```

Automated reproduction: `tests/security/test_mass_assignment.py`.

## Expected Secure Behavior

- `PUT /api/v1/users/me` should only ever be able to change fields that
  belong to the caller's own self-service scope (`full_name`, `password`).
  It must reject or silently ignore a `role` field, and in no case should
  it ever change the caller's own privilege level.
- Changing a user's `role` should remain possible only through the
  admin-only endpoint (`PATCH /api/v1/admin/users/{id}`), which already
  requires `get_current_admin_user`.

## Mitigation

Remove the privileged field from the self-service schema entirely — do
not reuse one schema for both self-service and admin-managed fields:

```python
class UserUpdate(BaseModel):
    full_name: str | None = ...
    password: str | None = ...
    # no `role` here
```

Additional defense in depth:

- Keep self-service and admin update schemas/services fully separate, so
  a field never becomes writable by accident because it exists on a
  shared model.
- Where an explicit allowlist of writable fields is unavoidable on a
  broader schema, enforce it in the service layer based on the caller's
  role, rather than trusting "the field wasn't null" as the only gate.
- Add a regression test asserting that no non-admin request can ever
  change `role`, `is_active`, or other privileged fields through any
  self-service endpoint.
