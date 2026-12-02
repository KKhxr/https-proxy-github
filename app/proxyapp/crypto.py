"""Symmetric encryption for secrets stored in SQLite (DNS keys, step keys)."""
from __future__ import annotations

from cryptography.fernet import Fernet, InvalidToken

from .config import FERNET_KEY, LEGACY_FERNET_KEY

_fernet = Fernet(FERNET_KEY)
_legacy_fernet = Fernet(LEGACY_FERNET_KEY)


class SecretError(RuntimeError):
    pass


def encrypt_text(value: str) -> str:
    return _fernet.encrypt(value.encode("utf-8")).decode("ascii")


def decrypt_text(value: str) -> str:
    try:
        return _fernet.decrypt(value.encode("ascii")).decode("utf-8")
    except (InvalidToken, ValueError):
        pass
    try:
        return _legacy_fernet.decrypt(value.encode("ascii")).decode("utf-8")
    except (InvalidToken, ValueError) as exc:
        raise SecretError("无法解密已保存的凭据，APP_SECRET 可能已更换") from exc
