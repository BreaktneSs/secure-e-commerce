"""
Weak Password Policy on registration and password change - FIXED.

See docs/security/weak-password-policy.md for the original vulnerability
write-up (OWASP API Security Top 10 API2:2023, CWE-521) and its
remediation.

These tests originally demonstrated the vulnerability (trivially weak
passwords like "1" or "a" were accepted). They now assert the opposite -
the fixed, secure behavior - so this file continues to serve as the
regression suite that keeps weak password acceptance from silently
reappearing here.

Endpoints: POST /api/v1/auth/register, PUT /api/v1/users/me
"""


def test_registration_rejects_a_one_character_password(client):
    """FIXED: a one-character password is rejected at registration."""
    response = client.post(
        "/api/v1/auth/register",
        json={"email": "weakpass@example.com", "full_name": "Weak Pass", "password": "1"},
    )

    assert response.status_code == 422


def test_registration_rejects_password_below_minimum_length(client):
    """FIXED: an 11-character password (one short of the 12-char minimum) is rejected."""
    response = client.post(
        "/api/v1/auth/register",
        json={"email": "tooshort@example.com", "full_name": "Too Short", "password": "Short1234ab"},
    )

    assert response.status_code == 422


def test_registration_rejects_password_with_only_letters(client):
    """FIXED: a long password with no digits at all is still rejected."""
    response = client.post(
        "/api/v1/auth/register",
        json={"email": "onlyletters@example.com", "full_name": "Only Letters", "password": "OnlyLettersNoDigits"},
    )

    assert response.status_code == 422


def test_registration_rejects_password_with_only_digits(client):
    """FIXED: a long password with no letters at all is still rejected."""
    response = client.post(
        "/api/v1/auth/register",
        json={"email": "onlydigits@example.com", "full_name": "Only Digits", "password": "123456789012"},
    )

    assert response.status_code == 422


def test_registration_accepts_a_reasonably_strong_password(client):
    """A 12+ character password with letters and digits is accepted, and can log in."""
    response = client.post(
        "/api/v1/auth/register",
        json={"email": "strongpass@example.com", "full_name": "Strong Pass", "password": "CorrectHorse1"},
    )
    assert response.status_code == 201

    login = client.post(
        "/api/v1/auth/login", data={"username": "strongpass@example.com", "password": "CorrectHorse1"}
    )
    assert login.status_code == 200


def test_password_change_rejects_weak_password(client):
    """FIXED: changing to a weak password is rejected the same way registration is."""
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

    assert response.status_code == 422

    # The old password must still work - the rejected change had no effect.
    relogin = client.post(
        "/api/v1/auth/login",
        data={"username": "weakchange@example.com", "password": "SuperSecret123"},
    )
    assert relogin.status_code == 200
