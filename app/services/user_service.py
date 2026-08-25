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
        # FIXED(Mass Assignment - was CWE-915): `role` is no longer a field
        # on UserUpdate at all (see app/schemas/user.py), so there is
        # nothing here that could apply it - self-service updates can only
        # ever touch full_name/password. Changing a role stays exclusive
        # to admin_update_user() below. See docs/security/mass-assignment.md.
        if data.full_name is not None:
            user.full_name = data.full_name
        if data.password is not None:
            user.hashed_password = hash_password(data.password)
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
