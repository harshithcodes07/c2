"""Password-based file encryption using AES-256-GCM and scrypt key derivation.

File format:  MAGIC(4) | VERSION(1) | SALT(16) | NONCE(12) | CIPHERTEXT+TAG
The header is authenticated as associated data, so any tampering is detected.
"""
import os
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

MAGIC = b"CVLT"
VERSION = b"\x01"
SALT_LEN = 16
NONCE_LEN = 12
HEADER_LEN = len(MAGIC) + len(VERSION) + SALT_LEN + NONCE_LEN
ENC_SUFFIX = ".enc"


class DecryptionError(Exception):
    """Raised when decryption fails (wrong password, corrupt or tampered file)."""


def _derive_key(password: str, salt: bytes) -> bytes:
    if not password:
        raise ValueError("Password must not be empty.")
    kdf = Scrypt(salt=salt, length=32, n=2**15, r=8, p=1)
    return kdf.derive(password.encode("utf-8"))


def encrypt_bytes(data: bytes, password: str) -> bytes:
    salt = os.urandom(SALT_LEN)
    nonce = os.urandom(NONCE_LEN)
    header = MAGIC + VERSION + salt + nonce
    ct = AESGCM(_derive_key(password, salt)).encrypt(nonce, data, header)
    return header + ct


def decrypt_bytes(blob: bytes, password: str) -> bytes:
    if len(blob) < HEADER_LEN + 16 or blob[:4] != MAGIC or blob[4:5] != VERSION:
        raise DecryptionError("Not a valid encrypted file.")
    header = blob[:HEADER_LEN]
    salt = blob[5 : 5 + SALT_LEN]
    nonce = blob[5 + SALT_LEN : HEADER_LEN]
    try:
        return AESGCM(_derive_key(password, salt)).decrypt(nonce, blob[HEADER_LEN:], header)
    except InvalidTag:
        raise DecryptionError("Wrong password or file has been tampered with.") from None


def encrypt_file(src: str, password: str, dst: str | None = None) -> str:
    dst = dst or src + ENC_SUFFIX
    Path(dst).write_bytes(encrypt_bytes(Path(src).read_bytes(), password))
    return dst


def decrypt_file(src: str, password: str, dst: str | None = None) -> str:
    if dst is None:
        dst = src[: -len(ENC_SUFFIX)] if src.endswith(ENC_SUFFIX) else src + ".dec"
    Path(dst).write_bytes(decrypt_bytes(Path(src).read_bytes(), password))
    return dst
