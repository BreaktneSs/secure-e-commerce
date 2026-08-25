"""
SQL Injection in product search - FIXED.

See docs/security/sql-injection.md for the original vulnerability
write-up (OWASP Top 10 A03:2021 - Injection, CWE-89) and its remediation.

These tests originally demonstrated the vulnerability (injection payloads
altering the query's logic). They now assert the opposite - the fixed,
secure behavior, where every payload is treated as inert literal text -
so this file continues to serve as the regression suite that keeps SQL
injection from silently reappearing here.

Endpoint: GET /api/v1/products?search={payload}

All payloads here are non-destructive (no DROP/DELETE/UPDATE).
"""


def create_product(client, headers, name="Widget", price="9.99", stock=10):
    response = client.post(
        "/api/v1/products",
        json={"name": name, "description": "A product", "price": price, "stock": stock},
        headers=headers,
    )
    return response.json()["id"]


def test_search_returns_only_matching_products(client, admin_headers):
    """Baseline: a normal search term only returns products whose name matches."""
    create_product(client, admin_headers, name="Laptop")
    create_product(client, admin_headers, name="Mouse")

    response = client.get("/api/v1/products", params={"search": "Laptop"})

    assert response.status_code == 200
    names = [p["name"] for p in response.json()]
    assert names == ["Laptop"]


def test_injection_payload_is_treated_as_literal_text(client, admin_headers):
    """
    FIXED: a classic `' OR '1'='1' --` payload is now just a (non-matching)
    literal search string - it returns zero products instead of bypassing
    the filter to return the whole catalog.
    """
    create_product(client, admin_headers, name="Laptop")
    create_product(client, admin_headers, name="Mouse")

    payload = "doesnotexist' OR '1'='1' --"
    response = client.get("/api/v1/products", params={"search": payload})

    assert response.status_code == 200
    assert response.json() == []


def test_boolean_injection_payloads_no_longer_influence_query_logic(client, admin_headers):
    """
    FIXED: appending a tautology (`AND '1'='1'`) vs. a contradiction
    (`AND '1'='2'`) no longer changes the result set - both are just
    literal substrings that don't match the product name "Laptop", so
    both now return zero results identically. Before the fix these two
    payloads produced different result counts (1 vs. 0), which was the
    blind SQLi oracle; that behavioral difference is what's actually
    being asserted against here.
    """
    create_product(client, admin_headers, name="Laptop")

    true_condition = client.get(
        "/api/v1/products", params={"search": "Laptop' AND '1'='1' --"}
    )
    false_condition = client.get(
        "/api/v1/products", params={"search": "Laptop' AND '1'='2' --"}
    )

    assert true_condition.status_code == 200
    assert false_condition.status_code == 200
    assert true_condition.json() == []
    assert false_condition.json() == []
    assert true_condition.json() == false_condition.json()
