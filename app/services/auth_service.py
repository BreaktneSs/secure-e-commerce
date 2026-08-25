from datetime import datetime, timedelta, timezone

from sqlalchemy.orm import Session

from app.core.config import settings
from app.core.exceptions import ConflictError, UnauthorizedError
from app.core.security import create_access_token, hash_password, verify_password
from app.models.user import User
from app.repositories.user_repository import UserRepository
from app.schemas.auth import Token
from app.schemas.user import UserCreate

_GENERIC_AUTH_ERROR = "Incorrect email or password"


def _is_locked(user: User) -> bool:
    if not user.locked_until:
        return False
    locked_until = user.locked_until
    # SQLite (used in tests) does not persist tzinfo on a DateTime(timezone=True)
    # column, so a value written as UTC comes back naive; Postgres (used at
    # runtime) preserves it. Treat a naive value as UTC either way so the
    # comparison below works identically on both.
    if locked_until.tzinfo is None:
        locked_until = locked_until.replace(tzinfo=timezone.utc)
    return locked_until > datetime.now(timezone.utc)


class AuthService:
    def __init__(self, db: Session):
        self.repo = UserRepository(db)

    def register(self, data: UserCreate) -> User:
        if self.repo.get_by_email(data.email):
            raise ConflictError("A user with this email already exists")

        user = User(
            email=data.email,
            full_name=data.full_name,
            hashed_password=hash_password(data.password),
        )
        return self.repo.create(user)

    def authenticate(self, email: str, password: str) -> User:
        # FIXED(Missing Rate Limit - was CWE-307): repeated failed attempts
        # lock the account out for LOGIN_LOCKOUT_MINUTES. The error message
        # stays identical to "wrong credentials" in every case (locked,
        # wrong password, unknown email) so a response can never be used to
        # tell these apart. See docs/security/missing-login-rate-limit.md.
        user = self.repo.get_by_email(email)

        if user and _is_locked(user):
            raise UnauthorizedError(_GENERIC_AUTH_ERROR)

        if not user or not verify_password(password, user.hashed_password):
            if user:
                user.failed_login_attempts += 1
                if user.failed_login_attempts >= settings.MAX_FAILED_LOGIN_ATTEMPTS:
                    user.locked_until = datetime.now(timezone.utc) + timedelta(
                        minutes=settings.LOGIN_LOCKOUT_MINUTES
                    )
                self.repo.update(user)
            raise UnauthorizedError(_GENERIC_AUTH_ERROR)

        if not user.is_active:
            raise UnauthorizedError("User is inactive")

        if user.failed_login_attempts or user.locked_until:
            user.failed_login_attempts = 0
            user.locked_until = None
            self.repo.update(user)

        return user

    def login(self, email: str, password: str) -> Token:
        user = self.authenticate(email, password)
        token = create_access_token(subject=str(user.id), role=user.role.value)
        return Token(access_token=token)
