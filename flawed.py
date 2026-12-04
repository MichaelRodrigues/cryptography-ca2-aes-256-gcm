
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


KEY_LENGTH = 32
NONCE_LENGTH = 12

# Deliberate vulnerability: fixed nonce reused for every encryption.
FIXED_NONCE = b"\x00" * NONCE_LENGTH


def generate_key() -> bytes:
    """Generate a 256-bit AES key."""
    return AESGCM.generate_key(bit_length=256)


def encrypt(
    key: bytes,
    plaintext: bytes,
    associated_data: bytes | None = None
) -> tuple[bytes, bytes]:
    """Encrypt using AES-256-GCM with a deliberately reused nonce."""

    if len(key) != KEY_LENGTH:
        raise ValueError("AES-256 requires a 32-byte key.")

    # SECURITY FLAW: the same nonce is reused for every encryption.
    nonce = FIXED_NONCE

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

    return AESGCM(key).decrypt(
        nonce,
        ciphertext,
        associated_data
    )
