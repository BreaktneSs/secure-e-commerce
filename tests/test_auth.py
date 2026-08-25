def test_register_and_login(client):
    response = client.post(
        "/api/v1/auth/register",
        json={"email": "alice@example.com", "full_name": "Alice", "password": "SuperSecret123"},
    )
    assert response.status_code == 201
    body = response.json()
    assert body["email"] == "alice@example.com"
    assert "password" not in body
    assert "hashed_password" not in body

    response = client.post(
        "/api/v1/auth/login",
        data={"username": "alice@example.com", "password": "SuperSecret123"},
    )
    assert response.status_code == 200
    assert "access_token" in response.json()


def test_register_duplicate_email_fails(client):
    payload = {"email": "bob@example.com", "full_name": "Bob", "password": "SuperSecret123"}
    client.post("/api/v1/auth/register", json=payload)
    response = client.post("/api/v1/auth/register", json=payload)
    assert response.status_code == 409


def test_login_wrong_password_fails(client):
    client.post(
        "/api/v1/auth/register",
        json={"email": "carol@example.com", "full_name": "Carol", "password": "SuperSecret123"},
    )
    response = client.post(
        "/api/v1/auth/login",
        data={"username": "carol@example.com", "password": "wrong-password"},
    )
    assert response.status_code == 401


def test_get_profile_requires_auth(client):
    response = client.get("/api/v1/users/me")
    assert response.status_code == 401


def test_get_profile(client, user_headers):
    response = client.get("/api/v1/users/me", headers=user_headers)
    assert response.status_code == 200
    assert response.json()["email"] == "user@example.com"
