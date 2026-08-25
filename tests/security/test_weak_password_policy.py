"""
Weak Password Policy on registration and password change.

See docs/security/weak-password-policy.md for the full vulnerability
write-up (OWASP API Security Top 10 API2:2023, CWE-521).

Endpoints: POST /api/v1/auth/register, PUT /api/v1/users/me
"""


def test_registration_accepts_single_character_password_vulnerable(client):
    """VULNERABLE: a one-character password is accepted at registration."""
    response = client.post(
        "/api/v1/auth/register",
        json={"email": "weakpass@example.com", "full_name": "Weak Pass", "password": "1"},
    )

    assert response.status_code == 201


def test_login_succeeds_with_trivially_weak_password_vulnerable(client):
    """VULNERABLE: the trivial password from registration also works at login."""
    client.post(
        "/api/v1/auth/register",
        json={"email": "weaklogin@example.com", "full_name": "Weak Login", "password": "a"},
    )

    response = client.post(
        "/api/v1/auth/login", data={"username": "weaklogin@example.com", "password": "a"}
    )

    assert response.status_code == 200
    assert "access_token" in response.json()


def test_password_change_accepts_weak_password_vulnerable(client):
    """VULNERABLE: changing an existing password also has no strength requirement."""
    client.post(
        "/api/v1/auth/register",
        json={"email": "weakchange@example.com", "full_name": "Weak Change", "password": "SuperSecret123"},
    )
    login = client.post(
        "/api/v1/auth/login",
        data={"username": "weakchange@example.com", "password": "SuperSecret123"},
    )
    headers = {"Authorization": f"Bearer {login.json()['access_token']}"}

    response = client.put("/api/v1/users/me", json={"password": "1"}, headers=headers)
    assert response.status_code == 200

    relogin = client.post(
        "/api/v1/auth/login", data={"username": "weakchange@example.com", "password": "1"}
    )
    assert relogin.status_code == 200
