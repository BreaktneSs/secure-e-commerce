def create_product(client, headers, name="Widget", price="9.99", stock=10):
    return client.post(
        "/api/v1/products",
        json={"name": name, "description": "A widget", "price": price, "stock": stock},
        headers=headers,
    )


def test_list_products_is_public(client):
    response = client.get("/api/v1/products")
    assert response.status_code == 200
    assert response.json() == []


def test_create_product_requires_admin(client, user_headers):
    response = create_product(client, user_headers)
    assert response.status_code == 403


def test_admin_can_create_and_list_products(client, admin_headers):
    response = create_product(client, admin_headers)
    assert response.status_code == 201
    product_id = response.json()["id"]

    response = client.get("/api/v1/products")
    assert response.status_code == 200
    assert len(response.json()) == 1

    response = client.get(f"/api/v1/products/{product_id}")
    assert response.status_code == 200
    assert response.json()["name"] == "Widget"


def test_admin_can_update_and_delete_product(client, admin_headers):
    product_id = create_product(client, admin_headers).json()["id"]

    response = client.put(
        f"/api/v1/products/{product_id}", json={"stock": 5}, headers=admin_headers
    )
    assert response.status_code == 200
    assert response.json()["stock"] == 5

    response = client.delete(f"/api/v1/products/{product_id}", headers=admin_headers)
    assert response.status_code == 204

    response = client.get(f"/api/v1/products/{product_id}")
    assert response.status_code == 404
