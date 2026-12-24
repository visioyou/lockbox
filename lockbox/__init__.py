"""Lockbox: password-based file encryption with AES-256-GCM."""

from .core import LockboxError, decrypt_bytes, encrypt_bytes

__version__ = "1.0.0"
__all__ = ["LockboxError", "decrypt_bytes", "encrypt_bytes", "__version__"]
