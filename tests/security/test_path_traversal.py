"""
Path Traversal in the receipt download endpoint - FIXED.

See docs/security/path-traversal.md for the original vulnerability
write-up (OWASP Top 10 A01:2021, CWE-22) and its remediation.

These tests originally demonstrated the vulnerability (a `../` payload
escaped storage/receipts/). They now assert the opposite - the fixed,
secure behavior - so this file continues to serve as the regression
suite that keeps path traversal from silently reappearing here.

Endpoint: GET /api/v1/receipts?filename={payload}
"""

TRAVERSAL_PAYLOAD = "../../lab/path-traversal/secret-notes.txt"


def create_product(client, headers, name="Widget", price="9.99", stock=10):
    response = client.post(
        "/api/v1/products",
        json={"name": name, "description": "A product", "price": price, "stock": stock},
        headers=headers,
    )
    return response.json()["id"]


def checkout_order(client, user_headers, admin_headers):
    product_id = create_product(client, admin_headers)
    client.post(
        "/api/v1/cart/items",
        json={"product_id": product_id, "quantity": 1},
        headers=user_headers,
    )
    return client.post("/api/v1/orders", headers=user_headers).json()["id"]


def test_receipt_download_requires_auth(client):
    response = client.get("/api/v1/receipts", params={"filename": "order-1.txt"})
    assert response.status_code == 401


def test_legitimate_receipt_download(client, user_headers, admin_headers):
    """Baseline: a receipt generated at checkout can be downloaded by its own name."""
    order_id = checkout_order(client, user_headers, admin_headers)

    response = client.get(
        "/api/v1/receipts", params={"filename": f"order-{order_id}.txt"}, headers=user_headers
    )

    assert response.status_code == 200
    body = response.json()
    assert body["filename"] == f"order-{order_id}.txt"
    assert f"Receipt for Order #{order_id}" in body["content"]


def test_unknown_receipt_returns_404(client, user_headers):
    response = client.get(
        "/api/v1/receipts", params={"filename": "order-999999.txt"}, headers=user_headers
    )
    assert response.status_code == 404


def test_path_traversal_payload_is_rejected(client, user_headers):
    """
    FIXED: a filename containing `../` sequences is rejected outright -
    it can no longer escape storage/receipts/ to read the lab fixture
    that lives outside it.
    """
    response = client.get(
        "/api/v1/receipts", params={"filename": TRAVERSAL_PAYLOAD}, headers=user_headers
    )

    assert response.status_code == 400


def test_absolute_path_payload_is_rejected(client, user_headers):
    """FIXED: an absolute path is also rejected, not just relative `../` traversal."""
    response = client.get(
        "/api/v1/receipts",
        params={"filename": "/etc/passwd"},
        headers=user_headers,
    )

    assert response.status_code == 400


def test_backslash_payload_is_rejected(client, user_headers):
    """FIXED: a backslash-based separator is rejected too, not just forward slashes."""
    response = client.get(
        "/api/v1/receipts",
        params={"filename": "..\\..\\lab\\path-traversal\\secret-notes.txt"},
        headers=user_headers,
    )

    assert response.status_code == 400
