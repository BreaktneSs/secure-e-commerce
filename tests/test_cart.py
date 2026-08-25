def create_product(client, headers, name="Widget", price="9.99", stock=10):
    response = client.post(
        "/api/v1/products",
        json={"name": name, "description": "A widget", "price": price, "stock": stock},
        headers=headers,
    )
    return response.json()["id"]


def test_cart_is_empty_by_default(client, user_headers):
    response = client.get("/api/v1/cart", headers=user_headers)
    assert response.status_code == 200
    assert response.json() == {"items": [], "total": 0}


def test_add_item_to_cart(client, user_headers, admin_headers):
    product_id = create_product(client, admin_headers)

    response = client.post(
        "/api/v1/cart/items",
        json={"product_id": product_id, "quantity": 2},
        headers=user_headers,
    )
    assert response.status_code == 201

    response = client.get("/api/v1/cart", headers=user_headers)
    body = response.json()
    assert len(body["items"]) == 1
    assert body["items"][0]["quantity"] == 2
    assert body["total"] == 19.98


def test_update_and_remove_cart_item(client, user_headers, admin_headers):
    product_id = create_product(client, admin_headers)
    item_id = client.post(
        "/api/v1/cart/items",
        json={"product_id": product_id, "quantity": 1},
        headers=user_headers,
    ).json()["id"]

    response = client.put(
        f"/api/v1/cart/items/{item_id}", json={"quantity": 5}, headers=user_headers
    )
    assert response.status_code == 200
    assert response.json()["quantity"] == 5

    response = client.delete(f"/api/v1/cart/items/{item_id}", headers=user_headers)
    assert response.status_code == 204

    response = client.get("/api/v1/cart", headers=user_headers)
    assert response.json()["items"] == []
