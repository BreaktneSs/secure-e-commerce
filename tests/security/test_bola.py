"""
Broken Object Level Authorization (BOLA / IDOR) on order retrieval - FIXED.

See docs/security/bola.md for the original vulnerability write-up
(OWASP API Security Top 10 - API1:2023, CWE-639) and its remediation.

These tests originally demonstrated the vulnerability (a non-owner could
read any order by id). They now assert the opposite - the fixed,
secure behavior - so this file continues to serve as the regression
suite that keeps BOLA from silently reappearing here.

Endpoint: GET /api/v1/orders/{order_id}
"""


def register_and_login(client, email: str, password: str = "SuperSecret123"):
    client.post(
        "/api/v1/auth/register",
        json={"email": email, "full_name": "Security Test User", "password": password},
    )
    login = client.post("/api/v1/auth/login", data={"username": email, "password": password})
    token = login.json()["access_token"]
    return {"Authorization": f"Bearer {token}"}


def create_product(client, headers, name="Widget", price="9.99", stock=10):
    response = client.post(
        "/api/v1/products",
        json={"name": name, "description": "A widget", "price": price, "stock": stock},
        headers=headers,
    )
    return response.json()["id"]


def test_owner_can_access_own_order(client, user_headers, admin_headers):
    """Baseline: the order owner can always retrieve their own order."""
    product_id = create_product(client, admin_headers)
    client.post(
        "/api/v1/cart/items",
        json={"product_id": product_id, "quantity": 1},
        headers=user_headers,
    )
    order_id = client.post("/api/v1/orders", headers=user_headers).json()["id"]

    response = client.get(f"/api/v1/orders/{order_id}", headers=user_headers)

    assert response.status_code == 200
    assert response.json()["id"] == order_id


def test_non_owner_cannot_access_others_order(client, user_headers, admin_headers):
    """
    FIXED: a completely unrelated, non-admin user can no longer retrieve an
    order that does not belong to them, even knowing its numeric id.
    """
    product_id = create_product(client, admin_headers)
    client.post(
        "/api/v1/cart/items",
        json={"product_id": product_id, "quantity": 1},
        headers=user_headers,
    )
    victim_order_id = client.post("/api/v1/orders", headers=user_headers).json()["id"]

    attacker_headers = register_and_login(client, "attacker@example.com")

    response = client.get(f"/api/v1/orders/{victim_order_id}", headers=attacker_headers)

    assert response.status_code == 403


def test_non_owner_cannot_enumerate_orders(client, user_headers, admin_headers):
    """FIXED: sequential order-id enumeration no longer discloses other users' orders."""
    product_id = create_product(client, admin_headers)

    order_ids = []
    for _ in range(3):
        client.post(
            "/api/v1/cart/items",
            json={"product_id": product_id, "quantity": 1},
            headers=user_headers,
        )
        order_ids.append(client.post("/api/v1/orders", headers=user_headers).json()["id"])

    attacker_headers = register_and_login(client, "enumerator@example.com")

    for order_id in order_ids:
        response = client.get(f"/api/v1/orders/{order_id}", headers=attacker_headers)
        assert response.status_code == 403


def test_admin_can_still_access_any_order(client, user_headers, admin_headers):
    """The fix must not break legitimate admin oversight of orders."""
    product_id = create_product(client, admin_headers)
    client.post(
        "/api/v1/cart/items",
        json={"product_id": product_id, "quantity": 1},
        headers=user_headers,
    )
    order_id = client.post("/api/v1/orders", headers=user_headers).json()["id"]

    response = client.get(f"/api/v1/orders/{order_id}", headers=admin_headers)

    assert response.status_code == 200
    assert response.json()["id"] == order_id
