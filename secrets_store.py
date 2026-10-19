"""Small encrypted-at-rest helper for optional project integration secrets."""

import base64
import hashlib
import os

from cryptography.fernet import Fernet, InvalidToken


PREFIX = "fernet:v1:"


def _fernet() -> Fernet:
    # A dedicated key is preferable in production.  Falling back to the Flask
    # secret keeps local setup simple while still avoiding plaintext in SQLite.
    source = os.environ.get("SECRETS_ENCRYPTION_KEY") or os.environ.get("FLASK_SECRET_KEY")
    if not source:
        raise RuntimeError("Cần FLASK_SECRET_KEY hoặc SECRETS_ENCRYPTION_KEY để mã hóa secret của project")
    key = base64.urlsafe_b64encode(hashlib.sha256(source.encode("utf-8")).digest())
    return Fernet(key)


def encrypt_secret(value: str) -> str:
    return PREFIX + _fernet().encrypt(value.encode("utf-8")).decode("ascii")


def decrypt_secret(value: str | None) -> str | None:
    if not value:
        return None
    if not value.startswith(PREFIX):
        # Compatibility for databases created before encrypted storage.  It is
        # re-encrypted the next time the owner saves a token in Settings.
        return value
    try:
        return _fernet().decrypt(value[len(PREFIX):].encode("ascii")).decode("utf-8")
    except InvalidToken as error:
        raise RuntimeError("Không thể giải mã secret của project; kiểm tra khóa mã hóa của môi trường") from error
