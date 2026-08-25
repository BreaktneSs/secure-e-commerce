# SQL Injection in Product Search

## Remediation Status

**FIXED** on branch `fix/security-vulnerabilities`
(`app/repositories/product_repository.py::ProductRepository.search_by_name()`)
by replacing the raw, string-formatted SQL with the SQLAlchemy ORM query
builder (`select(Product).where(Product.name.like(...))`), exactly the
mitigation described below — `name` is now always sent as a bound
parameter and can never be interpreted as SQL syntax. The rest of this
document is left exactly as originally written, describing the
vulnerability as it existed. Regression coverage:
`tests/security/test_sql_injection.py`.

This finding was independently confirmed by **two** different layers of
this pipeline before the fix — Semgrep (`avoid-sqlalchemy-text`, reading
the source) and OWASP ZAP (`SQL Injection` [40018], attacking the live
endpoint) — see [docs/security-pipeline.md](../security-pipeline.md).
Both should now report a clean result for this file/endpoint; see the fix
commit for the actual before/after re-scan.

## Description

The product search feature builds a raw SQL query by directly
string-concatenating (via an f-string) the user-supplied `search` query
parameter, instead of passing it to the database as a bound parameter. An
attacker can inject SQL metacharacters (`'`, `--`, boolean operators) that
are interpreted as query syntax rather than literal search text, allowing
them to alter the query's logic — bypassing the intended filter and probing
the database with classic boolean-based blind SQL injection techniques.

## Affected Endpoint

```
GET /api/v1/products?search={payload}
```

- Router: [app/api/v1/products.py](../../app/api/v1/products.py)
- Service: [app/services/product_service.py](../../app/services/product_service.py) —
  `ProductService.list_products()`
- Vulnerable query: [app/repositories/product_repository.py](../../app/repositories/product_repository.py) —
  `ProductRepository.search_by_name()`

## OWASP Classification

- **OWASP Top 10 (2021): A03:2021 — Injection**
- **OWASP API Security Top 10 (2019): API8:2019 — Injection** (the 2023
  edition folds injection risk into the general API landscape rather than
  a dedicated category, but the underlying flaw class is unchanged)

## CWE

- **CWE-89**: Improper Neutralization of Special Elements used in an SQL
  Command ('SQL Injection')

## Attack Scenario

1. An admin creates a normal product catalog, e.g. a product named
   `"Laptop"`.
2. An attacker calls `GET /api/v1/products?search=x' OR '1'='1' --`. The
   injected `' OR '1'='1'` turns the `WHERE` clause into an always-true
   condition, and `--` comments out the rest of the query. The endpoint
   returns **every product in the catalog**, regardless of the search
   term — a direct filter/logic bypass.
3. Using a **boolean-based blind** technique, the attacker sends two
   requests differing only in a boolean condition, e.g.
   `search=Laptop' AND '1'='1' --` vs. `search=Laptop' AND '1'='2' --`. The
   first returns the matching product, the second returns nothing. By
   observing this difference in result count, an attacker can infer
   arbitrary true/false facts about the database one bit at a time (e.g.,
   guess table/column names, extract data character by character) without
   ever seeing an error message or needing a destructive payload.
4. In a real deployment, depending on the database user's privileges, a
   more advanced UNION-based payload could be crafted to pull data from
   unrelated tables (e.g., `users`) into the response.

## Vulnerable Behavior

```python
# app/repositories/product_repository.py
def search_by_name(self, name: str, skip: int = 0, limit: int = 100) -> list[Product]:
    query = text(
        f"SELECT id FROM products WHERE name LIKE '%{name}%' ORDER BY id LIMIT {limit} OFFSET {skip}"
    )
    result = self.db.execute(query)
    ...
```

`name` comes straight from the `search` query parameter and is spliced into
the SQL text with an f-string. Nothing neutralizes `'`, `--`, or SQL
keywords before they reach the database.

## Reproduction

```bash
BASE=http://localhost:8000/api/v1

# Baseline: normal search only returns matching products
curl -s -G "$BASE/products" --data-urlencode "search=Laptop"

# 1) Filter bypass: returns ALL products even for a term that matches nothing
curl -s -G "$BASE/products" --data-urlencode "search=doesnotexist' OR '1'='1' --"

# 2) Boolean-based blind SQLi: compare result counts for a true vs. false condition
curl -s -G "$BASE/products" --data-urlencode "search=Laptop' AND '1'='1' --"   # matches
curl -s -G "$BASE/products" --data-urlencode "search=Laptop' AND '1'='2' --"   # empty
```

Automated, non-destructive reproduction: `tests/security/test_sql_injection.py`.

## Expected Secure Behavior

- `search` should only ever be treated as literal text to match against
  product names — never as SQL syntax.
- `search=doesnotexist' OR '1'='1' --` should return zero products (no
  product literally named that string), not the entire catalog.
- The two boolean-condition payloads above should return identical
  (empty) results, since neither is a real product name.

## Mitigation

Never build SQL by string-formatting user input. Use SQLAlchemy's query
builder (which parameterizes automatically) or, if raw SQL is unavoidable,
bind parameters explicitly instead of interpolating them into the string:

```python
def search_by_name(self, name: str, skip: int = 0, limit: int = 100) -> list[Product]:
    stmt = select(Product).where(Product.name.like(f"%{name}%")).offset(skip).limit(limit)
    return list(self.db.scalars(stmt))
```

Additional defense in depth:

- Prefer the ORM query builder over raw SQL for application code; reserve
  `text()` for cases that genuinely need it, and always pass values via
  `.bindparams(...)` / driver-level parameters, never via string
  interpolation.
- Apply least-privilege database credentials so that even a successful
  injection has limited blast radius.
- Add static analysis (e.g., Bandit's B608 "possible SQL injection") to CI
  in a later phase to catch this class of issue before merge.
