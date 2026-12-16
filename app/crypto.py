"""AES-256-GCM encryption at rest for user Hyperliquid API (Agent) private keys."""

from __future__ import annotations

import base64
import hashlib
import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def _derive_aes256_key(master_key: str) -> bytes:
    """Return a 32-byte key from a base64-encoded 32-byte key or passphrase."""
    raw = master_key.strip().encode("utf-8")
    if not raw:
        raise ValueError("Master encryption key must not be empty.")
    try:
        decoded = base64.urlsafe_b64decode(raw + b"=" * (-len(raw) % 4))
        if len(decoded) == 32:
            return decoded
    except Exception:
        pass
    # Fallback: deterministic 32-byte SHA-256 digest of the configured secret
    return hashlib.sha256(raw).digest()


def encrypt_secret(plaintext: str, master_key: str) -> str:
    """Encrypt a plaintext secret using AES-256-GCM with a random 96-bit nonce."""
    key = _derive_aes256_key(master_key)
    nonce = os.urandom(12)
    aesgcm = AESGCM(key)
    ciphertext = aesgcm.encrypt(nonce, plaintext.encode("utf-8"), None)
    return base64.urlsafe_b64encode(nonce + ciphertext).decode("ascii")


def decrypt_secret(token: str, master_key: str) -> str:
    """Decrypt an AES-256-GCM encrypted secret."""
    key = _derive_aes256_key(master_key)
    raw = base64.urlsafe_b64decode(token.encode("ascii"))
    if len(raw) < 13:
        raise ValueError("Invalid encrypted payload.")
    nonce, ciphertext = raw[:12], raw[12:]
    aesgcm = AESGCM(key)
    plaintext = aesgcm.decrypt(nonce, ciphertext, None)
    return plaintext.decode("utf-8")
