from fastapi import APIRouter, Depends, Query, status
from sqlalchemy.orm import Session

from app.api.deps import get_current_admin_user, get_db
from app.schemas.product import (
    ImagePreviewRequest,
    ImagePreviewResponse,
    ProductCreate,
    ProductRead,
    ProductUpdate,
)
from app.services.product_service import ProductService

router = APIRouter(prefix="/products", tags=["products"])


@router.get("", response_model=list[ProductRead])
def list_products(
    skip: int = Query(0, ge=0),
    limit: int = Query(100, ge=1, le=500),
    search: str | None = Query(default=None, description="Filter products by name"),
    db: Session = Depends(get_db),
):
    return ProductService(db).list_products(skip, limit, search)


@router.get("/{product_id}", response_model=ProductRead)
def get_product(product_id: int, db: Session = Depends(get_db)):
    return ProductService(db).get_product(product_id)


@router.post(
    "",
    response_model=ProductRead,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(get_current_admin_user)],
)
def create_product(data: ProductCreate, db: Session = Depends(get_db)):
    return ProductService(db).create_product(data)


@router.put(
    "/{product_id}",
    response_model=ProductRead,
    dependencies=[Depends(get_current_admin_user)],
)
def update_product(product_id: int, data: ProductUpdate, db: Session = Depends(get_db)):
    return ProductService(db).update_product(product_id, data)


@router.delete(
    "/{product_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    dependencies=[Depends(get_current_admin_user)],
)
def delete_product(product_id: int, db: Session = Depends(get_db)):
    ProductService(db).delete_product(product_id)


@router.post(
    "/{product_id}/image-preview",
    response_model=ImagePreviewResponse,
    dependencies=[Depends(get_current_admin_user)],
)
def preview_product_image(product_id: int, data: ImagePreviewRequest, db: Session = Depends(get_db)):
    return ProductService(db).fetch_image_preview(product_id, data.image_url)
