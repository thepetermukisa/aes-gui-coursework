"""
AES-GCM Encryption & Decryption Engine (PyCryptodome)
=====================================================
Simple, self-contained cryptographic module with zero hard-coded keys.

Functions used from PyCryptodome:
- Crypto.Random.get_random_bytes : Cryptographically secure random bytes (keys & nonces)
- Crypto.Hash.SHA256             : Converts a validated >=128-bit key into a 256-bit AES key
- Crypto.Cipher.AES              : AES-GCM authenticated encryption and decryption
"""

import base64

from Crypto.Cipher import AES
from Crypto.Hash import SHA256
from Crypto.Random import get_random_bytes

MIN_KEY_BYTES = 16   # 128-bit minimum secret key length
NONCE_BYTES = 12     # Standard 96-bit nonce for AES-GCM
TAG_BYTES = 16       # 128-bit GCM authentication tag


def generate_key() -> str:
    """Generate a random 128-bit (16-byte) secret key returned as 32 hex characters."""
    return get_random_bytes(16).hex()


def prepare_key(secret_key: str) -> bytes:
    """
    Validate that the user's secret key is at least 128 bits (16 bytes),
    then hash it with SHA-256 to produce a fixed 32-byte (256-bit) AES key.
    """
    key_bytes = secret_key.encode("utf-8")
    if len(key_bytes) < MIN_KEY_BYTES:
        raise ValueError(
            f"Secret key is too short ({len(key_bytes) * 8} bits). "
            f"Minimum required is 128 bits (16 characters)."
        )
    return SHA256.new(key_bytes).digest()


def encrypt_text(plaintext: str, secret_key: str) -> str:
    """
    Encrypt plaintext using AES-GCM.
    Returns Base64(nonce [12B] + auth tag [16B] + ciphertext).
    """
    if not plaintext:
        raise ValueError("Plaintext message cannot be empty.")

    aes_key = prepare_key(secret_key)
    nonce = get_random_bytes(NONCE_BYTES)

    cipher = AES.new(aes_key, AES.MODE_GCM, nonce=nonce)
    ciphertext, tag = cipher.encrypt_and_digest(plaintext.encode("utf-8"))

    # Combine nonce + tag + ciphertext so Decrypt has everything it needs
    combined = nonce + tag + ciphertext
    return base64.b64encode(combined).decode("ascii")


def decrypt_text(ciphertext_b64: str, secret_key: str) -> str:
    """
    Decrypt a Base64 AES-GCM package and verify its authentication tag.
    Raises ValueError if the format is invalid, key is wrong, or data was tampered with.
    """
    cleaned = ciphertext_b64.strip()
    if not cleaned:
        raise ValueError("Ciphertext cannot be empty.")

    aes_key = prepare_key(secret_key)

    try:
        raw = base64.b64decode(cleaned, validate=True)
    except Exception as exc:
        raise ValueError("Invalid Base64 ciphertext format.") from exc

    if len(raw) <= NONCE_BYTES + TAG_BYTES:
        raise ValueError("Ciphertext is too short or incomplete.")

    # Split the combined bytes back into nonce (12B), tag (16B), and ciphertext
    nonce = raw[:NONCE_BYTES]
    tag = raw[NONCE_BYTES : NONCE_BYTES + TAG_BYTES]
    ciphertext = raw[NONCE_BYTES + TAG_BYTES :]

    cipher = AES.new(aes_key, AES.MODE_GCM, nonce=nonce)
    try:
        plaintext_bytes = cipher.decrypt_and_verify(ciphertext, tag)
    except ValueError as exc:
        raise ValueError("Decryption failed: wrong secret key or tampered ciphertext.") from exc

    return plaintext_bytes.decode("utf-8")
