"""
Missing rate limiting on login.

See docs/security/missing-login-rate-limit.md for the full vulnerability
write-up (OWASP API Security Top 10 API4:2023, CWE-307).

Endpoint: POST /api/v1/auth/login
"""

FAILED_ATTEMPTS = 20


def test_repeated_failed_logins_are_never_throttled_vulnerable(client):
    """
    VULNERABLE: a large number of rapid failed login attempts against the
    same account are all processed identically - no 429, no increasing
    delay, no lockout status of any kind.
    """
    client.post(
        "/api/v1/auth/register",
        json={"email": "bruteforce@example.com", "full_name": "Target", "password": "CorrectHorseBattery1"},
    )

    statuses = []
    for i in range(FAILED_ATTEMPTS):
        response = client.post(
            "/api/v1/auth/login",
            data={"username": "bruteforce@example.com", "password": f"wrong-guess-{i}"},
        )
        statuses.append(response.status_code)

    # Every attempt is treated identically: plain 401, never throttled (429)
    # or otherwise blocked.
    assert statuses == [401] * FAILED_ATTEMPTS


def test_account_never_locks_out_after_many_failed_attempts_vulnerable(client):
    """VULNERABLE: after many failed attempts, the real password still logs in immediately."""
    client.post(
        "/api/v1/auth/register",
        json={"email": "nolockout@example.com", "full_name": "Target", "password": "CorrectHorseBattery1"},
    )

    for i in range(FAILED_ATTEMPTS):
        client.post(
            "/api/v1/auth/login",
            data={"username": "nolockout@example.com", "password": f"wrong-guess-{i}"},
        )

    response = client.post(
        "/api/v1/auth/login",
        data={"username": "nolockout@example.com", "password": "CorrectHorseBattery1"},
    )

    assert response.status_code == 200
    assert "access_token" in response.json()
