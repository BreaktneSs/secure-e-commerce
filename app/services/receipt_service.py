from pathlib import Path

from app.core.config import settings
from app.core.exceptions import NotFoundError
from app.models.order import Order


class ReceiptService:
    def read_receipt(self, filename: str) -> str:
        # VULNERABLE(Path Traversal - CWE-22): `filename` is joined directly into
        # the filesystem path with no sanitization or containment check, so
        # `../` sequences can escape RECEIPTS_DIR. See docs/security/path-traversal.md.
        file_path = Path(settings.RECEIPTS_DIR) / filename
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
