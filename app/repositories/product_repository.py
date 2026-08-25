from sqlalchemy import select, text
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
        # VULNERABLE(SQL Injection - CWE-89): `name` is concatenated directly into
        # the SQL string instead of using a bound parameter. See docs/security/sql-injection.md.
        query = text(
            f"SELECT id FROM products WHERE name LIKE '%{name}%' ORDER BY id LIMIT {limit} OFFSET {skip}"
        )
        result = self.db.execute(query)
        product_ids = [row[0] for row in result]
        products = [self.db.get(Product, pid) for pid in product_ids]
        return [p for p in products if p is not None]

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
