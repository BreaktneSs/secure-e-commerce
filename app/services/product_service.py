import ipaddress
import socket
from urllib.parse import urlparse

import httpx
from sqlalchemy.orm import Session

from app.core.exceptions import BadRequestError, NotFoundError
from app.models.product import Product
from app.repositories.product_repository import ProductRepository
from app.schemas.product import ImagePreviewResponse, ProductCreate, ProductUpdate

_ALLOWED_IMAGE_URL_SCHEMES = {"http", "https"}


def _is_safe_outbound_host(hostname: str) -> bool:
    """
    Resolve `hostname` and reject it if any resolved address falls in a
    private/loopback/link-local/reserved range - the SSRF fix. This blocks
    Docker-internal hostnames (e.g. `internal-service`, which resolves to
    an RFC1918 address on the compose network), `localhost`, and raw
    private IPs alike, without needing to hardcode any of them.
    """
    try:
        addr_infos = socket.getaddrinfo(hostname, None)
    except socket.gaierror:
        return False

    for _family, _type, _proto, _canonname, sockaddr in addr_infos:
        ip = ipaddress.ip_address(sockaddr[0])
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast:
            return False
    return True


class ProductService:
    def __init__(self, db: Session):
        self.repo = ProductRepository(db)

    def get_product(self, product_id: int) -> Product:
        product = self.repo.get_by_id(product_id)
        if not product:
            raise NotFoundError("Product not found")
        return product

    def list_products(self, skip: int = 0, limit: int = 100, search: str | None = None) -> list[Product]:
        # FIXED(ZAP DAST finding - see docs/security-pipeline.md > DAST
        # (OWASP ZAP)): a NUL byte in `search` reached psycopg2 unchecked,
        # which rejects it with a raised ValueError - an unhandled
        # exception that surfaced as a generic 500 instead of a clean 400.
        # Not a security vulnerability in the injection sense (nothing is
        # ever interpreted as SQL - see docs/security/sql-injection.md),
        # but an unhandled-input/error-handling gap DAST correctly caught.
        if search and "\x00" in search:
            raise BadRequestError("search must not contain NUL characters")
        if search:
            return self.repo.search_by_name(search, skip, limit)
        return self.repo.list_all(skip, limit)

    def create_product(self, data: ProductCreate) -> Product:
        product = Product(**data.model_dump())
        return self.repo.create(product)

    def update_product(self, product_id: int, data: ProductUpdate) -> Product:
        product = self.get_product(product_id)
        for field, value in data.model_dump(exclude_unset=True).items():
            setattr(product, field, value)
        return self.repo.update(product)

    def delete_product(self, product_id: int) -> None:
        product = self.get_product(product_id)
        self.repo.delete(product)

    def fetch_image_preview(self, product_id: int, image_url: str) -> ImagePreviewResponse:
        self.get_product(product_id)

        # FIXED(SSRF - was CWE-918): scheme is restricted to http(s), the
        # hostname is resolved and rejected if it maps to a private/
        # loopback/internal address, and redirects are no longer followed
        # automatically (a redirect could otherwise point at an internal
        # target after the initial host passed validation). See
        # docs/security/ssrf.md.
        parsed = urlparse(image_url)
        if parsed.scheme not in _ALLOWED_IMAGE_URL_SCHEMES or not parsed.hostname:
            raise BadRequestError("image_url must be an http(s) URL with a hostname")
        if not _is_safe_outbound_host(parsed.hostname):
            raise BadRequestError("image_url is not allowed")

        try:
            response = httpx.get(image_url, timeout=5.0, follow_redirects=False)
        except httpx.HTTPError as exc:
            raise BadRequestError(f"Could not fetch image_url: {exc}")

        return ImagePreviewResponse(
            url=image_url,
            status_code=response.status_code,
            content_type=response.headers.get("content-type"),
            content_length=len(response.content),
            preview=response.text[:500],
        )
