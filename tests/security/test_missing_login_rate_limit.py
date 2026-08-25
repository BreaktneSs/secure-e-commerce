"""
Missing rate limiting on login - FIXED.

See docs/security/missing-login-rate-limit.md for the original
vulnerability write-up (OWASP API Security Top 10 API4:2023, CWE-307)
and its remediation.

These tests originally demonstrated the vulnerability (unlimited failed
attempts, never throttled). They now assert the opposite - the fixed,
secure behavior (account lockout after repeated failures) - so this file
continues to serve as the regression suite that keeps unlimited login
attempts from silently reappearing here.

Endpoint: POST /api/v1/auth/login
"""

from datetime import datetime, timedelta, timezone

from app.core.config import settings
from tests.conftest import TestingSessionLocal


def _set_locked_until(email: str, when: datetime) -> None:
    from app.models.user import User

    db = TestingSessionLocal()
    user = db.query(User).filter(User.email == email).first()
    user.locked_until = when
    db.commit()
    db.close()


def test_account_locks_out_after_max_failed_attempts(client):
    """
    FIXED: after MAX_FAILED_LOGIN_ATTEMPTS wrong passwords, the account is
    locked - even the *correct* password is now rejected too, proving this
    is a real lockout and not just "still guessing wrong".
    """
    client.post(
        "/api/v1/auth/register",
        json={"email": "bruteforce@example.com", "full_name": "Target", "password": "CorrectHorse1"},
    )

    statuses = []
    for i in range(settings.MAX_FAILED_LOGIN_ATTEMPTS):
        response = client.post(
            "/api/v1/auth/login",
            data={"username": "bruteforce@example.com", "password": f"wrong-guess-{i}"},
        )
        statuses.append(response.status_code)

    assert statuses == [401] * settings.MAX_FAILED_LOGIN_ATTEMPTS

    response = client.post(
        "/api/v1/auth/login",
        data={"username": "bruteforce@example.com", "password": "CorrectHorse1"},
    )
    assert response.status_code == 401


def test_fewer_than_threshold_failed_attempts_does_not_lock_account(client):
    """FIXED: normal login still works fine if the account never crossed the threshold."""
    client.post(
        "/api/v1/auth/register",
        json={"email": "almostlocked@example.com", "full_name": "Target", "password": "CorrectHorse1"},
    )

    for i in range(settings.MAX_FAILED_LOGIN_ATTEMPTS - 1):
        client.post(
            "/api/v1/auth/login",
            data={"username": "almostlocked@example.com", "password": f"wrong-guess-{i}"},
        )

    response = client.post(
        "/api/v1/auth/login",
        data={"username": "almostlocked@example.com", "password": "CorrectHorse1"},
    )

    assert response.status_code == 200
    assert "access_token" in response.json()


def test_successful_login_resets_the_failed_attempt_counter(client):
    """FIXED: logging in successfully clears the counter, so a later burst starts fresh."""
    client.post(
        "/api/v1/auth/register",
        json={"email": "resetcounter@example.com", "full_name": "Target", "password": "CorrectHorse1"},
    )

    for i in range(settings.MAX_FAILED_LOGIN_ATTEMPTS - 1):
        client.post(
            "/api/v1/auth/login",
            data={"username": "resetcounter@example.com", "password": f"wrong-guess-{i}"},
        )
    client.post(
        "/api/v1/auth/login",
        data={"username": "resetcounter@example.com", "password": "CorrectHorse1"},
    )

    # One more wrong guess after a successful login should not be enough to
    # lock the account - the counter was reset, not carried over.
    response = client.post(
        "/api/v1/auth/login",
        data={"username": "resetcounter@example.com", "password": "still-wrong"},
    )
    assert response.status_code == 401

    response = client.post(
        "/api/v1/auth/login",
        data={"username": "resetcounter@example.com", "password": "CorrectHorse1"},
    )
    assert response.status_code == 200


def test_lockout_expires_after_the_configured_window(client):
    """
    FIXED: once `locked_until` is in the past, the account is usable again -
    the lockout is temporary, not permanent. Directly backdates
    `locked_until` rather than sleeping in the test for real minutes.
    """
    client.post(
        "/api/v1/auth/register",
        json={"email": "expiredlock@example.com", "full_name": "Target", "password": "CorrectHorse1"},
    )
    for i in range(settings.MAX_FAILED_LOGIN_ATTEMPTS):
        client.post(
            "/api/v1/auth/login",
            data={"username": "expiredlock@example.com", "password": f"wrong-guess-{i}"},
        )
    # Confirm it's actually locked first.
    still_locked = client.post(
        "/api/v1/auth/login",
        data={"username": "expiredlock@example.com", "password": "CorrectHorse1"},
    )
    assert still_locked.status_code == 401

    _set_locked_until("expiredlock@example.com", datetime.now(timezone.utc) - timedelta(minutes=1))

    response = client.post(
        "/api/v1/auth/login",
        data={"username": "expiredlock@example.com", "password": "CorrectHorse1"},
    )
    assert response.status_code == 200
