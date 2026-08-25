from sqlalchemy.orm import Session

from app.core.exceptions import BadRequestError, ForbiddenError, NotFoundError
from app.models.order import Order, OrderItem, OrderStatus
from app.models.user import UserRole
from app.repositories.cart_repository import CartRepository
from app.repositories.order_repository import OrderRepository
from app.repositories.product_repository import ProductRepository
from app.services.receipt_service import ReceiptService


class OrderService:
    def __init__(self, db: Session):
        self.order_repo = OrderRepository(db)
        self.cart_repo = CartRepository(db)
        self.product_repo = ProductRepository(db)

    def create_order_from_cart(self, user_id: int) -> Order:
        cart_items = self.cart_repo.list_by_user(user_id)
        if not cart_items:
            raise BadRequestError("Cart is empty")

        order_items: list[OrderItem] = []
        total_amount = 0

        for cart_item in cart_items:
            product = self.product_repo.get_by_id(cart_item.product_id)
            if not product:
                raise NotFoundError(f"Product {cart_item.product_id} no longer exists")
            if product.stock < cart_item.quantity:
                raise BadRequestError(f"Insufficient stock for product '{product.name}'")

            product.stock -= cart_item.quantity
            order_items.append(
                OrderItem(
                    product_id=product.id,
                    quantity=cart_item.quantity,
                    unit_price=product.price,
                )
            )
            total_amount += float(product.price) * cart_item.quantity

        order = Order(
            user_id=user_id,
            status=OrderStatus.PENDING,
            total_amount=total_amount,
            items=order_items,
        )
        created = self.order_repo.create(order)
        self.cart_repo.delete_all_by_user(user_id)
        ReceiptService.write_receipt(created)
        return created

    def get_order(self, order_id: int, requesting_user_id: int, requesting_user_role: UserRole) -> Order:
        order = self.order_repo.get_by_id(order_id)
        if not order:
            raise NotFoundError("Order not found")
        # FIXED(BOLA - was CWE-639): only the order's owner or an admin may
        # view it. See docs/security/bola.md for the original vulnerability
        # and its remediation.
        if requesting_user_role != UserRole.ADMIN and order.user_id != requesting_user_id:
            raise ForbiddenError("Not enough permissions to view this order")
        return order

    def list_my_orders(self, user_id: int, skip: int = 0, limit: int = 100) -> list[Order]:
        return self.order_repo.list_by_user(user_id, skip, limit)

    def list_all_orders(self, skip: int = 0, limit: int = 100) -> list[Order]:
        return self.order_repo.list_all(skip, limit)
