from datetime import datetime

from pydantic import BaseModel, ConfigDict, EmailStr, Field

from app.models.user import UserRole


class UserBase(BaseModel):
    email: EmailStr
    full_name: str = Field(min_length=1, max_length=255)


class UserCreate(UserBase):
    # VULNERABLE(Weak Password Policy): no meaningful minimum length or
    # complexity is enforced. See docs/security/weak-password-policy.md.
    password: str = Field(min_length=1, max_length=128)


class UserUpdate(BaseModel):
    # FIXED(Mass Assignment - was CWE-915): `role` is deliberately not a
    # field on this self-service schema - it must never be settable
    # through the caller's own profile update, only through the
    # admin-only AdminUserUpdate below. See docs/security/mass-assignment.md.
    full_name: str | None = Field(default=None, min_length=1, max_length=255)
    # VULNERABLE(Weak Password Policy): same lack of enforcement applies when
    # changing an existing password. See docs/security/weak-password-policy.md.
    password: str | None = Field(default=None, min_length=1, max_length=128)


class UserRead(UserBase):
    model_config = ConfigDict(from_attributes=True)

    id: int
    role: UserRole
    is_active: bool
    created_at: datetime


class AdminUserUpdate(BaseModel):
    full_name: str | None = Field(default=None, min_length=1, max_length=255)
    role: UserRole | None = None
    is_active: bool | None = None
