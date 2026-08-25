from sqlalchemy.orm import Session

from app.core.exceptions import NotFoundError
from app.models.cart import CartItem
from app.repositories.cart_repository import CartRepository
from app.repositories.product_repository import ProductRepository
from app.schemas.cart import CartItemCreate, CartItemUpdate, CartRead


class CartService:
    def __init__(self, db: Session):
        self.cart_repo = CartRepository(db)
        self.product_repo = ProductRepository(db)

    def get_cart(self, user_id: int) -> CartRead:
        items = self.cart_repo.list_by_user(user_id)
        total = sum(float(item.product.price) * item.quantity for item in items)
        return CartRead(items=items, total=total)

    def add_item(self, user_id: int, data: CartItemCreate) -> CartItem:
        product = self.product_repo.get_by_id(data.product_id)
        if not product:
            raise NotFoundError("Product not found")

        existing = self.cart_repo.get_by_user_and_product(user_id, data.product_id)
        if existing:
            existing.quantity += data.quantity
            return self.cart_repo.update(existing)

        item = CartItem(user_id=user_id, product_id=data.product_id, quantity=data.quantity)
        return self.cart_repo.create(item)

    def update_item(self, user_id: int, item_id: int, data: CartItemUpdate) -> CartItem:
        item = self._get_owned_item(user_id, item_id)
        item.quantity = data.quantity
        return self.cart_repo.update(item)

    def remove_item(self, user_id: int, item_id: int) -> None:
        item = self._get_owned_item(user_id, item_id)
        self.cart_repo.delete(item)

    def _get_owned_item(self, user_id: int, item_id: int) -> CartItem:
        item = self.cart_repo.get_by_id(item_id)
        if not item or item.user_id != user_id:
            raise NotFoundError("Cart item not found")
        return item
