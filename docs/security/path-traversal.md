# Path Traversal in Receipt Download

## Remediation Status

**FIXED** on branch `fix/security-vulnerabilities`
(`app/services/receipt_service.py::ReceiptService.read_receipt()`) by
rejecting any path separator (`/`, `\`) or `..` segment in `filename`
outright, then independently re-verifying the resolved absolute path is
still a descendant of `RECEIPTS_DIR` before opening it — the mitigation
described below, applied as written. Regression coverage:
`tests/security/test_path_traversal.py`.

## Description

When an order is checked out, the API generates a plain-text receipt file
under a dedicated `storage/receipts/` directory. A download endpoint lets
an authenticated user fetch a receipt by filename. The endpoint builds the
filesystem path by directly joining the user-supplied `filename` onto the
receipts directory, with no sanitization and no check that the resolved
path actually stays inside that directory. An attacker can supply a
filename containing `../` sequences to escape `storage/receipts/` entirely
and read any file the API process has access to elsewhere in the
container.

## Affected Endpoint

```
GET /api/v1/receipts?filename={payload}
```

- Router: [app/api/v1/receipts.py](../../app/api/v1/receipts.py)
- Vulnerable logic: [app/services/receipt_service.py](../../app/services/receipt_service.py) —
  `ReceiptService.read_receipt()`

## OWASP Classification

- **OWASP Top 10 (2021): A01:2021 — Broken Access Control** (path traversal
  is explicitly listed as a contributing weakness under this category)
- **OWASP API Security Top 10 (2019): API8:2019 — Injection** (path
  traversal is a filesystem-path injection variant; the 2023 edition folds
  this risk into the general landscape rather than a dedicated item)

## CWE

- **CWE-22**: Improper Limitation of a Pathname to a Restricted Directory
  ('Path Traversal')

## Attack Scenario

1. A user checks out an order (`POST /api/v1/orders`). The API writes a
   receipt to `storage/receipts/order-{id}.txt` and the user can fetch it
   legitimately via `GET /api/v1/receipts?filename=order-{id}.txt`.
2. An attacker (any authenticated user — no special privilege is needed)
   instead sends `GET /api/v1/receipts?filename=../../lab/path-traversal/secret-notes.txt`.
3. The server joins that value onto `storage/receipts/` unchanged. The
   resulting path (`storage/receipts/../../lab/path-traversal/secret-notes.txt`)
   resolves, at the operating system level, to a file completely outside
   the receipts directory — in this lab, a fake internal notes file
   created specifically to demonstrate the escape safely.
4. The endpoint returns that file's content as if it were a receipt.
5. The same technique generalizes to any file readable by the API
   process inside the container — for example, application source under
   `app/`, or the `.env` file the container was started with, which would
   leak `DATABASE_URL` and `SECRET_KEY` (the latter enabling forged JWTs —
   see [jwt-weakness.md](jwt-weakness.md) once that vulnerability lands).
   This lab intentionally targets only its own dedicated lab file so the
   test stays deterministic and does not depend on real deployment
   secrets.

## Vulnerable Behavior

```python
# app/services/receipt_service.py
def read_receipt(self, filename: str) -> str:
    file_path = Path(settings.RECEIPTS_DIR) / filename
    if not file_path.is_file():
        raise NotFoundError("Receipt not found")
    return file_path.read_text(errors="replace")
```

`filename` comes straight from the `filename` query parameter and is
joined onto `RECEIPTS_DIR` with no normalization, no check for `..`
segments, and no verification that the final resolved path is still a
descendant of `RECEIPTS_DIR`.

## Reproduction

```bash
BASE=http://localhost:8000/api/v1

# Register/login any user
TOKEN=$(curl -s -X POST $BASE/auth/login -d "username=buyer@lab.com&password=BuyerPass123" \
  | python3 -c "import json,sys;print(json.load(sys.stdin)['access_token'])")

# Legitimate use: download your own order's receipt
curl -s -G "$BASE/receipts" --data-urlencode "filename=order-1.txt" \
  -H "Authorization: Bearer $TOKEN"

# Path traversal: escape storage/receipts/ to read a file outside it
curl -s -G "$BASE/receipts" \
  --data-urlencode "filename=../../lab/path-traversal/secret-notes.txt" \
  -H "Authorization: Bearer $TOKEN"
# -> HTTP 200, "content" contains the lab's out-of-directory secret file
```

Automated reproduction: `tests/security/test_path_traversal.py`.

## Expected Secure Behavior

- `filename` should be restricted to a plain filename with no path
  separators (`/`) and no `..` segments.
- After joining, the resolved absolute path must be verified to still be
  a descendant of `RECEIPTS_DIR` before the file is opened; anything that
  resolves outside it should be rejected with `400 Bad Request` (not
  silently served, and not distinguished from "not found" in a way that
  helps an attacker probe further).

## Mitigation

```python
def read_receipt(self, filename: str) -> str:
    if "/" in filename or "\\" in filename or ".." in filename:
        raise BadRequestError("Invalid filename")

    base_dir = Path(settings.RECEIPTS_DIR).resolve()
    file_path = (base_dir / filename).resolve()
    if not file_path.is_relative_to(base_dir):
        raise BadRequestError("Invalid filename")

    if not file_path.is_file():
        raise NotFoundError("Receipt not found")
    return file_path.read_text(errors="replace")
```

Additional defense in depth:

- Prefer an opaque identifier (e.g., the numeric order id, re-validated
  for ownership) over a client-supplied filename whenever possible,
  generating the actual filename server-side.
- Run the process with a filesystem user/permissions that cannot read
  anything outside the directories it genuinely needs.
- Add automated tests (like this vulnerability's own test suite) that
  assert traversal payloads are rejected, so a future refactor cannot
  reintroduce this silently.
