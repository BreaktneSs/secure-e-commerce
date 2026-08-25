# Server-Side Request Forgery (SSRF) in Product Image Preview

## Remediation Status

**FIXED** on branch `fix/security-vulnerabilities`
(`app/services/product_service.py::ProductService.fetch_image_preview()`)
by adding scheme validation, DNS resolution + private/loopback/link-local
IP blocking (`_is_safe_outbound_host()`), and disabling automatic
redirect following — the mitigation described below. Regression coverage:
`tests/security/test_ssrf.py`.

**Known residual limitation (not fully solved, documented honestly):**
the hostname is resolved once, before the request is made; a
sophisticated DNS-rebinding attack (the name resolves to a safe IP at
validation time, then to a private IP by the time the actual HTTP
connection is opened moments later) is not defended against here, since
that requires pinning the validated IP for the connection itself rather
than re-resolving — a deeper change than this fix scope covers. Disabling
redirect-following closes the more practical variant of that same
class of bypass (an initially-safe URL redirecting to an internal one).

## Description

The product image preview feature lets an admin supply a URL that the
server fetches on their behalf, to show what the image looks like (status
code, content type, size, a text preview) before saving it to a product.
The implementation performs no validation on the target of that request:
no scheme allowlist, no DNS/IP restriction, and no blocking of private or
internal network ranges. As a result, the API server can be made to issue
HTTP requests to arbitrary destinations — including services on the
internal Docker network that are never meant to be reachable from outside
the application — and the response body is echoed straight back to the
caller.

## Affected Endpoint

```
POST /api/v1/products/{product_id}/image-preview
Body: {"image_url": "<attacker-controlled URL>"}
```

- Router: [app/api/v1/products.py](../../app/api/v1/products.py)
- Vulnerable logic: [app/services/product_service.py](../../app/services/product_service.py) —
  `ProductService.fetch_image_preview()`

## OWASP Classification

- **OWASP API Security Top 10 (2023): API7:2023 — Server Side Request Forgery**
- **OWASP Top 10 (2021): A10:2021 — Server-Side Request Forgery (SSRF)**

## CWE

- **CWE-918**: Server-Side Request Forgery (SSRF)

## Attack Flow

1. The lab's `docker-compose.yml` defines an `internal-service` container
   that serves a plain-text file over HTTP on port `9000`. It has **no**
   `ports:` mapping to the host — by design, it is only reachable from
   other containers on the Docker Compose network, simulating an internal
   admin/reporting service that should never be internet-facing.
2. An authenticated admin (or anyone who can reach this admin-only
   endpoint — see note below) calls the image-preview endpoint, but
   instead of a real image URL, supplies the internal service's address:
   `http://internal-service:9000/report.txt`.
3. The API container resolves `internal-service` on the Docker network
   (something an external attacker could never do directly) and fetches
   the file.
4. The endpoint returns the fetched content in the `preview` field of its
   response — leaking the internal service's data to the caller, even
   though that caller has no direct network path to `internal-service`.
5. The same technique generalizes to any address the API container can
   reach but a public client cannot: other internal containers, the
   Docker-internal DNS names of `db`/`api` themselves, cloud metadata
   endpoints in a real cloud deployment, or `localhost`/loopback
   addresses on the API container itself.

> Note: this endpoint is admin-only, so an external attacker first needs
> admin credentials (or a way to trick an admin into calling it, e.g. via
> a separate vulnerability such as [mass assignment](mass-assignment.md)
> role escalation). SSRF here is a **pivot** vulnerability: it is not
> about *who* can trigger the request, but about the fact that *nothing
> validates where the request goes* once triggered.

## Vulnerable Behavior

```python
# app/services/product_service.py
def fetch_image_preview(self, product_id: int, image_url: str) -> ImagePreviewResponse:
    self.get_product(product_id)
    response = httpx.get(image_url, timeout=5.0, follow_redirects=True)
    return ImagePreviewResponse(
        url=image_url,
        status_code=response.status_code,
        content_type=response.headers.get("content-type"),
        content_length=len(response.content),
        preview=response.text[:500],
    )
```

`image_url` comes directly from the request body and is passed to
`httpx.get()` unchanged — no scheme check, no hostname/IP allowlist or
denylist, and `follow_redirects=True` even allows an attacker to bounce
through an initially-innocuous-looking URL that redirects to an internal
target.

## Reproduction

```bash
BASE=http://localhost:8000/api/v1

# Login as admin (see README for how to promote a user to admin)
TOKEN=$(curl -s -X POST $BASE/auth/login -d "username=admin@lab.com&password=AdminPass123" \
  | python3 -c "import json,sys;print(json.load(sys.stdin)['access_token'])")

# Create a product to attach the preview call to
PRODUCT_ID=$(curl -s -X POST $BASE/products -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"name":"Laptop","description":"d","price":"999.99","stock":5}' \
  | python3 -c "import json,sys;print(json.load(sys.stdin)['id'])")

# Instead of a real image URL, target the internal-only lab service
curl -s -X POST "$BASE/products/$PRODUCT_ID/image-preview" \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"image_url": "http://internal-service:9000/report.txt"}'
# -> HTTP 200, "preview" contains the internal-service's confidential
#    lab report, even though internal-service is not reachable from the host.
```

Automated reproduction: `tests/security/test_ssrf.py`.

## Expected Secure Behavior

- The server should only fetch URLs that point to an explicit allowlist of
  trusted, public image hosts (or, at minimum, refuse private/internal
  network ranges, `localhost`, and non-`http(s)` schemes).
- A request targeting `internal-service`, `localhost`, `127.0.0.1`,
  `db`, `api`, or any RFC 1918 private address should be rejected before
  any outbound request is made, returning `400 Bad Request`.
- Redirects to disallowed destinations should not be followed silently.

## Mitigation

- Validate `image_url` against an allowlist of trusted hosts/schemes
  before making any request; reject everything else outright.
- Resolve the hostname and reject the request if it resolves to a
  private/loopback/link-local IP range (defense against DNS rebinding),
  re-checking after any redirect rather than trusting the original host.
- Disable automatic redirect following, or re-validate the destination on
  every hop.
- Set a short timeout and a response size cap so the fetch cannot be used
  to pivot into a large internal transfer or a slow-loris style hang.
- Run outbound fetches from a network-segmented component with no route
  to internal-only services, so even a successful SSRF cannot reach them.
