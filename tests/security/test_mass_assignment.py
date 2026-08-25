"""
Mass Assignment / Broken Object Property Level Authorization in profile
update - FIXED.

See docs/security/mass-assignment.md for the original vulnerability
write-up (OWASP API Security Top 10 API3:2023, CWE-915) and its
remediation.

These tests originally demonstrated the vulnerability (a `role: admin`
field on the self-service update payload actually promoted the caller).
They now assert the opposite - the fixed, secure behavior - so this file
continues to serve as the regression suite that keeps mass assignment
from silently reappearing here.

Endpoint: PUT /api/v1/users/me
"""


def register_and_login(client, email: str, password: str = "SuperSecret123"):
    client.post(
        "/api/v1/auth/register",
        json={"email": email, "full_name": "Mass Assignment Test User", "password": password},
    )
    login = client.post("/api/v1/auth/login", data={"username": email, "password": password})
    token = login.json()["access_token"]
    return {"Authorization": f"Bearer {token}"}


def test_new_user_starts_as_regular_user(client):
    headers = register_and_login(client, "plain@example.com")

    response = client.get("/api/v1/users/me", headers=headers)

    assert response.status_code == 200
    assert response.json()["role"] == "user"


def test_regular_user_cannot_access_admin_routes(client):
    headers = register_and_login(client, "noadmin@example.com")

    response = client.get("/api/v1/admin/users", headers=headers)

    assert response.status_code == 403


def test_legitimate_profile_update_only_changes_allowed_fields(client):
    """Baseline: updating full_name works and does not touch role."""
    headers = register_and_login(client, "legit@example.com")

    response = client.put("/api/v1/users/me", json={"full_name": "New Name"}, headers=headers)

    assert response.status_code == 200
    body = response.json()
    assert body["full_name"] == "New Name"
    assert body["role"] == "user"


def test_self_promotion_via_profile_update_is_blocked(client):
    """
    FIXED: `role` is no longer a field on the self-service update schema at
    all, so sending `role: admin` to a user's own profile update is simply
    ignored (unknown field) rather than applied - the caller stays a
    regular user.
    """
    headers = register_and_login(client, "escalate@example.com")

    response = client.put("/api/v1/users/me", json={"role": "admin"}, headers=headers)

    assert response.status_code == 200
    assert response.json()["role"] == "user"

    # No escalation happened: a fresh token still can't reach admin routes.
    login = client.post(
        "/api/v1/auth/login", data={"username": "escalate@example.com", "password": "SuperSecret123"}
    )
    new_headers = {"Authorization": f"Bearer {login.json()['access_token']}"}

    response = client.get("/api/v1/admin/users", headers=new_headers)
    assert response.status_code == 403


def test_role_field_combined_with_legitimate_update_is_ignored(client):
    """FIXED: even alongside a legitimate field, `role` in the payload has no effect."""
    headers = register_and_login(client, "combo@example.com")

    response = client.put(
        "/api/v1/users/me",
        json={"full_name": "New Name", "role": "admin"},
        headers=headers,
    )

    assert response.status_code == 200
    body = response.json()
    assert body["full_name"] == "New Name"
    assert body["role"] == "user"
