from __future__ import annotations

from passlib.context import CryptContext
from passlib.exc import PasswordSizeError

_pwd_context = CryptContext(schemes=["argon2"], deprecated="auto")


def hash_password(password: str) -> str:
    return _pwd_context.hash(password)


def verify_password(password: str, password_hash: str) -> bool:
    try:
        return _pwd_context.verify(password, password_hash)
    except PasswordSizeError:  # over 4096 characters: never a real one
        return False


def hash_token(token: str) -> str:
    return _pwd_context.hash(token)


def verify_token(token: str, token_hash: str) -> bool:
    return verify_password(token, token_hash)
