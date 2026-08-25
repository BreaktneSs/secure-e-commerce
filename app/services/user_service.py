from sqlalchemy.orm import Session

from app.core.exceptions import NotFoundError
from app.core.security import hash_password
from app.models.user import User
from app.repositories.user_repository import UserRepository
from app.schemas.user import AdminUserUpdate, UserUpdate


class UserService:
    def __init__(self, db: Session):
        self.repo = UserRepository(db)

    def get_profile(self, user_id: int) -> User:
        user = self.repo.get_by_id(user_id)
        if not user:
            raise NotFoundError("User not found")
        return user

    def update_profile(self, user: User, data: UserUpdate) -> User:
        if data.full_name is not None:
            user.full_name = data.full_name
        if data.password is not None:
            user.hashed_password = hash_password(data.password)
        # VULNERABLE(Mass Assignment - CWE-915): `role` is applied from client
        # input with no check that the caller is privileged to change it, so a
        # regular user can self-promote via their own profile update. See
        # docs/security/mass-assignment.md.
        if data.role is not None:
            user.role = data.role
        return self.repo.update(user)

    def list_users(self, skip: int = 0, limit: int = 100) -> list[User]:
        return self.repo.list_all(skip, limit)

    def admin_update_user(self, user_id: int, data: AdminUserUpdate) -> User:
        user = self.get_profile(user_id)
        if data.full_name is not None:
            user.full_name = data.full_name
        if data.role is not None:
            user.role = data.role
        if data.is_active is not None:
            user.is_active = data.is_active
        return self.repo.update(user)
