"""
Missing security headers - found by OWASP ZAP (DAST), not part of the
original 6 documented vulnerabilities. See docs/security-pipeline.md >
DAST (OWASP ZAP) for the scan findings and > SCA (Trivy) for context on
this pipeline's remediation phases in general.

Endpoint: any (the middleware applies to every response)
"""


def test_x_content_type_options_header_present(client):
    response = client.get("/api/v1/health")
    assert response.headers.get("x-content-type-options") == "nosniff"


def test_cross_origin_resource_policy_header_present(client):
    response = client.get("/api/v1/health")
    assert response.headers.get("cross-origin-resource-policy") == "same-origin"


def test_security_headers_present_on_error_responses_too(client):
    """The middleware wraps every response, including 404s - not just the happy path."""
    response = client.get("/api/v1/products/999999")
    assert response.status_code == 404
    assert response.headers.get("x-content-type-options") == "nosniff"
    assert response.headers.get("cross-origin-resource-policy") == "same-origin"
