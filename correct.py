
import os

from cryptography.hazmat.primitives.ciphers.aead import AESGCM


KEY_LENGTH = 32
NONCE_LENGTH = 12


def generate_key() -> bytes:
    """Generate a secure 256-bit AES key."""
    return AESGCM.generate_key(bit_length=256)


def encrypt(
    key: bytes,
    plaintext: bytes,
    associated_data: bytes | None = None
) -> tuple[bytes, bytes]:
    """Encrypt and authenticate plaintext using AES-256-GCM."""

    if len(key) != KEY_LENGTH:
        raise ValueError("AES-256 requires a 32-byte key.")

    # Generate a fresh 96-bit nonce for this encryption.
    nonce = os.urandom(NONCE_LENGTH)

    # The returned value contains ciphertext followed by its
    # 128-bit authentication tag.
    ciphertext = AESGCM(key).encrypt(
        nonce,
        plaintext,
        associated_data
    )

    return nonce, ciphertext


def decrypt(
    key: bytes,
    nonce: bytes,
    ciphertext: bytes,
    associated_data: bytes | None = None
) -> bytes:
    """Decrypt ciphertext and verify its authentication tag."""

    if len(key) != KEY_LENGTH:
        raise ValueError("AES-256 requires a 32-byte key.")

    if len(nonce) != NONCE_LENGTH:
        raise ValueError("The nonce must be 12 bytes.")

    # Invalid authentication causes cryptography.exceptions.InvalidTag.
    return AESGCM(key).decrypt(
        nonce,
        ciphertext,
        associated_data
    )

