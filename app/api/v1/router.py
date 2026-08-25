from fastapi import APIRouter

from app.api.v1 import admin, auth, cart, health, orders, products, receipts, users

api_router = APIRouter()

api_router.include_router(health.router)
api_router.include_router(auth.router)
api_router.include_router(users.router)
api_router.include_router(products.router)
api_router.include_router(cart.router)
api_router.include_router(orders.router)
api_router.include_router(receipts.router)
api_router.include_router(admin.router)
