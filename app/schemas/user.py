import re
from datetime import datetime

from pydantic import BaseModel, ConfigDict, EmailStr, Field, field_validator

from app.models.user import UserRole


def _validate_password_strength(value: str) -> str:
    # FIXED(Weak Password Policy - was CWE-521): favors length (NIST
    # SP 800-63B guidance) plus a minimal letters+digits requirement over
    # forced complexity rules that push users toward predictable patterns.
    # See docs/security/weak-password-policy.md.
    if not re.search(r"[A-Za-z]", value) or not re.search(r"\d", value):
        raise ValueError("Password must contain both letters and digits")
    return value


class UserBase(BaseModel):
    email: EmailStr
    full_name: str = Field(min_length=1, max_length=255)


class UserCreate(UserBase):
    password: str = Field(min_length=12, max_length=128)

    @field_validator("password")
    @classmethod
    def _validate_password(cls, value: str) -> str:
        return _validate_password_strength(value)


class UserUpdate(BaseModel):
    # FIXED(Mass Assignment - was CWE-915): `role` is deliberately not a
    # field on this self-service schema - it must never be settable
    # through the caller's own profile update, only through the
    # admin-only AdminUserUpdate below. See docs/security/mass-assignment.md.
    full_name: str | None = Field(default=None, min_length=1, max_length=255)
    password: str | None = Field(default=None, min_length=12, max_length=128)

    @field_validator("password")
    @classmethod
    def _validate_password(cls, value: str | None) -> str | None:
        return _validate_password_strength(value) if value is not None else value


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
