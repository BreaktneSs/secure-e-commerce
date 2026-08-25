from pathlib import Path

from app.core.config import settings
from app.core.exceptions import BadRequestError, NotFoundError
from app.models.order import Order


class ReceiptService:
    def read_receipt(self, filename: str) -> str:
        # FIXED(Path Traversal - was CWE-22): reject any path separator or
        # ".." segment outright, then re-verify the resolved absolute path
        # is still a descendant of RECEIPTS_DIR before opening it - belt
        # and suspenders, since either check alone would already stop the
        # documented payload. See docs/security/path-traversal.md.
        if "/" in filename or "\\" in filename or ".." in filename:
            raise BadRequestError("Invalid filename")

        base_dir = Path(settings.RECEIPTS_DIR).resolve()
        file_path = (base_dir / filename).resolve()
        if not file_path.is_relative_to(base_dir):
            raise BadRequestError("Invalid filename")

        if not file_path.is_file():
            raise NotFoundError("Receipt not found")
        return file_path.read_text(errors="replace")

    @staticmethod
    def write_receipt(order: Order) -> None:
        receipts_dir = Path(settings.RECEIPTS_DIR)
        receipts_dir.mkdir(parents=True, exist_ok=True)

        lines = [f"Receipt for Order #{order.id}", f"Status: {order.status.value}", ""]
        for item in order.items:
            lines.append(f"- {item.product.name} x{item.quantity} @ {item.unit_price}")
        lines.append("")
        lines.append(f"Total: {order.total_amount}")

        (receipts_dir / f"order-{order.id}.txt").write_text("\n".join(lines))
