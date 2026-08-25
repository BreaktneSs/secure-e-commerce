"""
Server-Side Request Forgery (SSRF) in the product image-preview endpoint - FIXED.

See docs/security/ssrf.md for the original vulnerability write-up
(OWASP API Security Top 10 API7:2023, CWE-918) and its remediation.

These tests originally demonstrated the vulnerability (the server would
fetch and leak an internal-only address). They now assert the opposite -
the fixed, secure behavior - so this file continues to serve as the
regression suite that keeps SSRF from silently reappearing here.

Endpoint: POST /api/v1/products/{product_id}/image-preview

These tests target only `internal-service`, a lab-only container defined
in docker-compose.yml with no host port mapping. It exists specifically to
demonstrate SSRF without touching any real external system. Running the
suite outside Docker (where `internal-service` cannot resolve) will make
the "still resolvable" assumption behind some of these assertions moot;
the lab is designed to run via `docker compose exec api pytest`.
"""

INTERNAL_SERVICE_URL = "http://internal-service:9000/report.txt"


def create_product(client, headers, name="Widget", price="9.99", stock=10):
    response = client.post(
        "/api/v1/products",
        json={"name": name, "description": "A product", "price": price, "stock": stock},
        headers=headers,
    )
    return response.json()["id"]


def test_image_preview_requires_admin(client, user_headers, admin_headers):
    product_id = create_product(client, admin_headers)

    response = client.post(
        f"/api/v1/products/{product_id}/image-preview",
        json={"image_url": INTERNAL_SERVICE_URL},
        headers=user_headers,
    )

    assert response.status_code == 403


def test_image_preview_blocks_internal_only_service(client, admin_headers):
    """
    FIXED: the server no longer fetches an internal-only address supplied
    by the caller - `internal-service` resolves to a private address on
    the Docker network, which is now rejected before any request is made.
    """
    product_id = create_product(client, admin_headers)

    response = client.post(
        f"/api/v1/products/{product_id}/image-preview",
        json={"image_url": INTERNAL_SERVICE_URL},
        headers=admin_headers,
    )

    assert response.status_code == 400


def test_image_preview_blocks_loopback_address(client, admin_headers):
    """FIXED: an explicit loopback address is rejected too, not just the lab hostname."""
    product_id = create_product(client, admin_headers)

    response = client.post(
        f"/api/v1/products/{product_id}/image-preview",
        json={"image_url": "http://127.0.0.1:9000/report.txt"},
        headers=admin_headers,
    )

    assert response.status_code == 400


def test_image_preview_rejects_disallowed_scheme(client, admin_headers):
    """FIXED: only http(s) URLs are accepted - no network call is even attempted."""
    product_id = create_product(client, admin_headers)

    response = client.post(
        f"/api/v1/products/{product_id}/image-preview",
        json={"image_url": "file:///etc/passwd"},
        headers=admin_headers,
    )

    assert response.status_code == 400


def test_image_preview_unknown_product_returns_404(client, admin_headers):
    response = client.post(
        "/api/v1/products/999999/image-preview",
        json={"image_url": INTERNAL_SERVICE_URL},
        headers=admin_headers,
    )

    assert response.status_code == 404
