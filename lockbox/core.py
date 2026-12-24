"""Password-based file encryption with AES-256-GCM.

File format (all integers big-endian):

    magic      4 bytes   b"LBX1"
    salt       16 bytes  random, unique per file
    nonce      12 bytes  random, unique per file
    ciphertext rest      AES-256-GCM ciphertext with the 16-byte tag appended

The 256-bit key is derived from the password with PBKDF2-HMAC-SHA256
(600,000 iterations, the OWASP recommendation). The header (magic, salt,
nonce) is passed as additional authenticated data, so tampering with any
byte of the file makes decryption fail instead of silently producing
corrupted output.
"""

from __future__ import annotations

import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

MAGIC = b"LBX1"
SALT_LEN = 16
NONCE_LEN = 12
KEY_LEN = 32  # AES-256
ITERATIONS = 600_000
HEADER_LEN = len(MAGIC) + SALT_LEN + NONCE_LEN
SUFFIX = ".lockbox"


class LockboxError(Exception):
    """Raised for wrong passwords, tampered files, and bad input."""


def _derive_key(password: str, salt: bytes) -> bytes:
    if not password:
        raise LockboxError("Password must not be empty.")
    kdf = PBKDF2HMAC(
        algorithm=SHA256(), length=KEY_LEN, salt=salt, iterations=ITERATIONS
    )
    return kdf.derive(password.encode("utf-8"))


def encrypt_bytes(plaintext: bytes, password: str) -> bytes:
    salt = os.urandom(SALT_LEN)
    nonce = os.urandom(NONCE_LEN)
    header = MAGIC + salt + nonce
    key = _derive_key(password, salt)
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, header)
    return header + ciphertext


def decrypt_bytes(blob: bytes, password: str) -> bytes:
    if len(blob) < HEADER_LEN + 16:
        raise LockboxError("File is too short to be a Lockbox file.")
    header, ciphertext = blob[:HEADER_LEN], blob[HEADER_LEN:]
    magic, salt, nonce = header[:4], header[4:20], header[20:]
    if magic != MAGIC:
        raise LockboxError("Not a Lockbox file (bad magic header).")
    key = _derive_key(password, salt)
    try:
        return AESGCM(key).decrypt(nonce, ciphertext, header)
    except InvalidTag:
        raise LockboxError(
            "Decryption failed: wrong password or the file was tampered with."
        ) from None


def encrypt_file(src: str, dst: str, password: str) -> int:
    with open(src, "rb") as fh:
        plaintext = fh.read()
    blob = encrypt_bytes(plaintext, password)
    with open(dst, "wb") as fh:
        fh.write(blob)
    return len(blob)


def decrypt_file(src: str, dst: str, password: str) -> int:
    with open(src, "rb") as fh:
        blob = fh.read()
    plaintext = decrypt_bytes(blob, password)
    with open(dst, "wb") as fh:
        fh.write(plaintext)
    return len(plaintext)
