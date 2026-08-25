"""
JWT signature verification - FIXED.

See docs/security/jwt-weakness.md for the original vulnerability write-up
(OWASP API Security Top 10 API2:2023, CWE-347) and its remediation.

These tests originally demonstrated the vulnerability (a token signed
with any key, or an expired one, was still accepted). They now assert
the opposite - the fixed, secure behavior - so this file continues to
serve as the regression suite that keeps this from silently reappearing.

Underlying logic: app/core/security.py::decode_access_token()
"""

import time

import jwt

from app.core.config import settings


def forge_token(user_id: int, role: str = "user", **extra_claims) -> str:
    """
    Build a JWT signed with a key the server never provided to us - the
    attacker never sees the real SECRET_KEY and never calls /auth/login.
    """
    payload = {"sub": str(user_id), "role": role, **extra_claims}
    return jwt.encode(payload, key="attacker-does-not-know-real-secret", algorithm="HS256")


def test_garbage_token_is_still_rejected(client):
    """Baseline: a token that isn't a validly-structured JWT at all is rejected."""
    response = client.get(
        "/api/v1/users/me", headers={"Authorization": "Bearer not-a-real-jwt-at-all"}
    )
    assert response.status_code == 401


def test_forged_token_with_wrong_signing_key_is_rejected(client):
    """
    FIXED: a token signed with any key other than the server's real
    SECRET_KEY is now rejected outright - the attacker can no longer
    impersonate a victim just by knowing their user id.
    """
    client.post(
        "/api/v1/auth/register",
        json={"email": "victim@example.com", "full_name": "Victim", "password": "SuperSecret123"},
    )
    legit_login = client.post(
        "/api/v1/auth/login", data={"username": "victim@example.com", "password": "SuperSecret123"}
    )
    legit_headers = {"Authorization": f"Bearer {legit_login.json()['access_token']}"}
    victim_id = client.get("/api/v1/users/me", headers=legit_headers).json()["id"]

    forged_token = forge_token(victim_id)

    response = client.get("/api/v1/users/me", headers={"Authorization": f"Bearer {forged_token}"})

    assert response.status_code == 401


def test_forged_token_no_longer_reaches_admin_endpoints(client, admin_headers):
    """FIXED: forging a token for a known admin id no longer grants admin access."""
    admin_id = client.get("/api/v1/users/me", headers=admin_headers).json()["id"]

    forged_token = forge_token(admin_id, role="admin")

    response = client.get(
        "/api/v1/admin/users", headers={"Authorization": f"Bearer {forged_token}"}
    )

    assert response.status_code == 401


def test_forged_expired_token_is_rejected(client):
    """FIXED: a forged, expired token is rejected (for its bad signature alone already)."""
    client.post(
        "/api/v1/auth/register",
        json={"email": "expired@example.com", "full_name": "Expired", "password": "SuperSecret123"},
    )
    login = client.post(
        "/api/v1/auth/login", data={"username": "expired@example.com", "password": "SuperSecret123"}
    )
    headers = {"Authorization": f"Bearer {login.json()['access_token']}"}
    user_id = client.get("/api/v1/users/me", headers=headers).json()["id"]

    expired_token = forge_token(user_id, exp=int(time.time()) - 3600)

    response = client.get("/api/v1/users/me", headers={"Authorization": f"Bearer {expired_token}"})

    assert response.status_code == 401


def test_genuinely_signed_but_expired_token_is_rejected(client):
    """
    FIXED: isolates expiration checking specifically, using the server's
    real SECRET_KEY (not a forged one) with an expired `exp` - this used
    to be silently skipped as a side effect of disabled signature
    verification, independent of any forgery.
    """
    client.post(
        "/api/v1/auth/register",
        json={"email": "genuinely-expired@example.com", "full_name": "Expired", "password": "SuperSecret123"},
    )
    login = client.post(
        "/api/v1/auth/login",
        data={"username": "genuinely-expired@example.com", "password": "SuperSecret123"},
    )
    headers = {"Authorization": f"Bearer {login.json()['access_token']}"}
    user_id = client.get("/api/v1/users/me", headers=headers).json()["id"]

    real_but_expired_token = jwt.encode(
        {"sub": str(user_id), "role": "user", "exp": int(time.time()) - 3600},
        key=settings.SECRET_KEY,
        algorithm=settings.ALGORITHM,
    )

    response = client.get(
        "/api/v1/users/me", headers={"Authorization": f"Bearer {real_but_expired_token}"}
    )

    assert response.status_code == 401


def test_legitimately_issued_token_still_works(client):
    """Sanity: a normal, real login-issued token is unaffected by the fix."""
    client.post(
        "/api/v1/auth/register",
        json={"email": "legit-jwt@example.com", "full_name": "Legit", "password": "SuperSecret123"},
    )
    login = client.post(
        "/api/v1/auth/login", data={"username": "legit-jwt@example.com", "password": "SuperSecret123"}
    )
    headers = {"Authorization": f"Bearer {login.json()['access_token']}"}

    response = client.get("/api/v1/users/me", headers=headers)

    assert response.status_code == 200
    assert response.json()["email"] == "legit-jwt@example.com"
