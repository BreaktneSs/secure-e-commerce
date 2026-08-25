from fastapi import APIRouter, Depends, Query

from app.api.deps import get_current_user
from app.models.user import User
from app.schemas.receipt import ReceiptRead
from app.services.receipt_service import ReceiptService

router = APIRouter(prefix="/receipts", tags=["receipts"])


@router.get("", response_model=ReceiptRead)
def get_receipt(
    filename: str = Query(..., description="Receipt filename, e.g. order-1.txt"),
    current_user: User = Depends(get_current_user),
):
    content = ReceiptService().read_receipt(filename)
    return ReceiptRead(filename=filename, content=content)
