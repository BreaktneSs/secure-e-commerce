from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.order import Order


class OrderRepository:
    def __init__(self, db: Session):
        self.db = db

    def get_by_id(self, order_id: int) -> Order | None:
        return self.db.get(Order, order_id)

    def list_by_user(self, user_id: int, skip: int = 0, limit: int = 100) -> list[Order]:
        return list(
            self.db.scalars(
                select(Order).where(Order.user_id == user_id).offset(skip).limit(limit)
            )
        )

    def list_all(self, skip: int = 0, limit: int = 100) -> list[Order]:
        return list(self.db.scalars(select(Order).offset(skip).limit(limit)))

    def create(self, order: Order) -> Order:
        self.db.add(order)
        self.db.commit()
        self.db.refresh(order)
        return order
