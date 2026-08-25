def create_product(client, headers, name="Widget", price="9.99", stock=10):
    response = client.post(
        "/api/v1/products",
        json={"name": name, "description": "A widget", "price": price, "stock": stock},
        headers=headers,
    )
    return response.json()["id"]


def test_checkout_creates_order_and_clears_cart(client, user_headers, admin_headers):
    product_id = create_product(client, admin_headers, stock=10)
    client.post(
        "/api/v1/cart/items",
        json={"product_id": product_id, "quantity": 3},
        headers=user_headers,
    )

    response = client.post("/api/v1/orders", headers=user_headers)
    assert response.status_code == 201
    order = response.json()
    assert order["status"] == "pending"
    assert len(order["items"]) == 1
    assert order["items"][0]["quantity"] == 3

    cart = client.get("/api/v1/cart", headers=user_headers).json()
    assert cart["items"] == []

    product = client.get(f"/api/v1/products/{product_id}").json()
    assert product["stock"] == 7


def test_checkout_with_empty_cart_fails(client, user_headers):
    response = client.post("/api/v1/orders", headers=user_headers)
    assert response.status_code == 400


def test_checkout_insufficient_stock_fails(client, user_headers, admin_headers):
    product_id = create_product(client, admin_headers, stock=1)
    client.post(
        "/api/v1/cart/items",
        json={"product_id": product_id, "quantity": 5},
        headers=user_headers,
    )
    response = client.post("/api/v1/orders", headers=user_headers)
    assert response.status_code == 400


def test_user_cannot_view_others_order(client, user_headers, admin_headers):
    product_id = create_product(client, admin_headers)
    client.post(
        "/api/v1/cart/items",
        json={"product_id": product_id, "quantity": 1},
        headers=user_headers,
    )
    order_id = client.post("/api/v1/orders", headers=user_headers).json()["id"]

    other_headers_response = client.post(
        "/api/v1/auth/register",
        json={"email": "eve@example.com", "full_name": "Eve", "password": "SuperSecret123"},
    )
    assert other_headers_response.status_code == 201
    login = client.post(
        "/api/v1/auth/login",
        data={"username": "eve@example.com", "password": "SuperSecret123"},
    )
    eve_headers = {"Authorization": f"Bearer {login.json()['access_token']}"}

    response = client.get(f"/api/v1/orders/{order_id}", headers=eve_headers)
    assert response.status_code == 403


def test_admin_can_view_any_order(client, user_headers, admin_headers):
    product_id = create_product(client, admin_headers)
    client.post(
        "/api/v1/cart/items",
        json={"product_id": product_id, "quantity": 1},
        headers=user_headers,
    )
    order_id = client.post("/api/v1/orders", headers=user_headers).json()["id"]

    response = client.get(f"/api/v1/orders/{order_id}", headers=admin_headers)
    assert response.status_code == 200

    response = client.get("/api/v1/admin/orders", headers=admin_headers)
    assert response.status_code == 200
    assert len(response.json()) == 1
