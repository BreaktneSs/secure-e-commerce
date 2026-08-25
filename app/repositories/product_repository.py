from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.product import Product


class ProductRepository:
    def __init__(self, db: Session):
        self.db = db

    def get_by_id(self, product_id: int) -> Product | None:
        return self.db.get(Product, product_id)

    def list_all(self, skip: int = 0, limit: int = 100) -> list[Product]:
        return list(self.db.scalars(select(Product).offset(skip).limit(limit)))

    def search_by_name(self, name: str, skip: int = 0, limit: int = 100) -> list[Product]:
        # FIXED(SQL Injection - was CWE-89): uses the ORM query builder, so
        # `name` is always sent as a bound parameter, never interpolated into
        # SQL text. See docs/security/sql-injection.md.
        stmt = (
            select(Product)
            .where(Product.name.like(f"%{name}%"))
            .order_by(Product.id)
            .limit(limit)
            .offset(skip)
        )
        return list(self.db.scalars(stmt))

    def create(self, product: Product) -> Product:
        self.db.add(product)
        self.db.commit()
        self.db.refresh(product)
        return product

    def update(self, product: Product) -> Product:
        self.db.commit()
        self.db.refresh(product)
        return product

    def delete(self, product: Product) -> None:
        self.db.delete(product)
        self.db.commit()
