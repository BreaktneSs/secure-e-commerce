from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.api.deps import get_current_admin_user, get_db
from app.schemas.order import OrderRead
from app.schemas.user import AdminUserUpdate, UserRead
from app.services.order_service import OrderService
from app.services.user_service import UserService

router = APIRouter(prefix="/admin", tags=["admin"], dependencies=[Depends(get_current_admin_user)])


@router.get("/users", response_model=list[UserRead])
def list_users(
    skip: int = Query(0, ge=0),
    limit: int = Query(100, ge=1, le=500),
    db: Session = Depends(get_db),
):
    return UserService(db).list_users(skip, limit)


@router.get("/users/{user_id}", response_model=UserRead)
def get_user(user_id: int, db: Session = Depends(get_db)):
    return UserService(db).get_profile(user_id)


@router.patch("/users/{user_id}", response_model=UserRead)
def update_user(user_id: int, data: AdminUserUpdate, db: Session = Depends(get_db)):
    return UserService(db).admin_update_user(user_id, data)


@router.get("/orders", response_model=list[OrderRead])
def list_orders(
    skip: int = Query(0, ge=0),
    limit: int = Query(100, ge=1, le=500),
    db: Session = Depends(get_db),
):
    return OrderService(db).list_all_orders(skip, limit)
