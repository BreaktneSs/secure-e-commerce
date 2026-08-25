"""
Broken Object Level Authorization (BOLA / IDOR) on order retrieval.

See docs/security/bola.md for the full vulnerability write-up
(OWASP API Security Top 10 - API1:2023, CWE-639).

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


def test_non_owner_can_access_others_order_vulnerable(client, user_headers, admin_headers):
    """
    VULNERABLE: a completely unrelated, non-admin user can retrieve an order
    that does not belong to them just by knowing/guessing its numeric id.

    Once the vulnerability in app/services/order_service.py::OrderService.get_order
    is fixed, this test's assertion should flip to `== 403`.
    """
    product_id = create_product(client, admin_headers)
    client.post(
        "/api/v1/cart/items",
        json={"product_id": product_id, "quantity": 1},
        headers=user_headers,
    )
    victim_order_id = client.post("/api/v1/orders", headers=user_headers).json()["id"]

    attacker_headers = register_and_login(client, "attacker@example.com")
    attacker_id = client.get("/api/v1/users/me", headers=attacker_headers).json()["id"]

    response = client.get(f"/api/v1/orders/{victim_order_id}", headers=attacker_headers)

    # Insecure behavior being demonstrated: the attacker gets the victim's order.
    assert response.status_code == 200
    body = response.json()
    assert body["id"] == victim_order_id
    assert body["user_id"] != attacker_id  # sanity check: it's not the attacker's own order


def test_non_owner_can_enumerate_multiple_orders_vulnerable(client, user_headers, admin_headers):
    """VULNERABLE: order ids can be enumerated sequentially to harvest all orders."""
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
        assert response.status_code == 200
