import httpx
from sqlalchemy.orm import Session

from app.core.exceptions import BadRequestError, NotFoundError
from app.models.product import Product
from app.repositories.product_repository import ProductRepository
from app.schemas.product import ImagePreviewResponse, ProductCreate, ProductUpdate


class ProductService:
    def __init__(self, db: Session):
        self.repo = ProductRepository(db)

    def get_product(self, product_id: int) -> Product:
        product = self.repo.get_by_id(product_id)
        if not product:
            raise NotFoundError("Product not found")
        return product

    def list_products(self, skip: int = 0, limit: int = 100, search: str | None = None) -> list[Product]:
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

        # VULNERABLE(SSRF - CWE-918): `image_url` is fetched server-side with no
        # restriction on scheme, host or IP (no allowlist, no blocking of private/
        # internal network ranges). See docs/security/ssrf.md.
        try:
            response = httpx.get(image_url, timeout=5.0, follow_redirects=True)
        except httpx.HTTPError as exc:
            raise BadRequestError(f"Could not fetch image_url: {exc}")

        return ImagePreviewResponse(
            url=image_url,
            status_code=response.status_code,
            content_type=response.headers.get("content-type"),
            content_length=len(response.content),
            preview=response.text[:500],
        )
