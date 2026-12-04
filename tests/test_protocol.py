
import pytest

from cryptography.exceptions import InvalidTag

from correct import (
    generate_key as generate_correct_key,
    encrypt as correct_encrypt,
    decrypt as correct_decrypt,
)

from flawed import (
    generate_key as generate_flawed_key,
    encrypt as flawed_encrypt,
)

from attack import recover_plaintext


def test_correct_encryption_and_nonce_generation():
    """Verify encryption, decryption and fresh nonce generation."""

    key = generate_correct_key()
    plaintext = b"Confidential assessment message"
    aad = b"account=alice"

    nonce1, ciphertext1 = correct_encrypt(key, plaintext, aad)
    nonce2, ciphertext2 = correct_encrypt(key, plaintext, aad)

    assert len(key) == 32
    assert len(nonce1) == 12
    assert len(nonce2) == 12
    assert nonce1 != nonce2
    assert ciphertext1 != ciphertext2

    assert correct_decrypt(key, nonce1, ciphertext1, aad) == plaintext
    assert correct_decrypt(key, nonce2, ciphertext2, aad) == plaintext


def test_correct_implementation_rejects_tampering():
    """Verify that altered ciphertext and incorrect AAD are rejected."""

    key = generate_correct_key()
    plaintext = b"Authenticated message"
    aad = b"account=alice"

    nonce, ciphertext = correct_encrypt(key, plaintext, aad)

    tampered = bytearray(ciphertext)
    tampered[0] ^= 1

    with pytest.raises(InvalidTag):
        correct_decrypt(key, nonce, bytes(tampered), aad)

    with pytest.raises(InvalidTag):
        correct_decrypt(key, nonce, ciphertext, b"account=bob")


def test_flawed_implementation_reuses_nonce():
    """Verify that the flawed implementation reuses its nonce."""

    key = generate_flawed_key()

    nonce1, ciphertext1 = flawed_encrypt(key, b"First message")
    nonce2, ciphertext2 = flawed_encrypt(key, b"Second message")

    assert nonce1 == nonce2
    assert ciphertext1 != ciphertext2


def test_nonce_reuse_attack_recovers_plaintext():
    """Verify recovery of a target plaintext using known plaintext."""

    key = generate_flawed_key()

    known_plaintext = b"Meet me at the old bridge"
    target_plaintext = b"Send the funds to account"

    nonce1, ciphertext1 = flawed_encrypt(key, known_plaintext)
    nonce2, ciphertext2 = flawed_encrypt(key, target_plaintext)

    assert len(known_plaintext) == len(target_plaintext)
    assert nonce1 == nonce2

    recovered = recover_plaintext(
        known_plaintext,
        nonce1,
        ciphertext1,
        nonce2,
        ciphertext2,
    )

    assert recovered == target_plaintext


def test_nonce_reuse_attack_fails_against_correct_implementation():
    """Verify that fresh nonces prevent the demonstrated recovery attack."""

    key = generate_correct_key()

    known_plaintext = b"Meet me at the old bridge"
    target_plaintext = b"Send the funds to account"

    nonce1, ciphertext1 = correct_encrypt(key, known_plaintext)
    nonce2, ciphertext2 = correct_encrypt(key, target_plaintext)

    # The correct implementation must generate different nonces.
    assert nonce1 != nonce2

    # The same recovery attack must reject the different nonces.
    with pytest.raises(ValueError, match="The nonces are not identical"):
        recover_plaintext(
            known_plaintext,
            nonce1,
            ciphertext1,
            nonce2,
            ciphertext2
        )


def test_correct_implementation_matches_aes_256_gcm_test_case_14(monkeypatch):
    """Validate AES-256-GCM against the published Test Case 14."""

    key = bytes(32)
    nonce = bytes(12)
    plaintext = bytes(16)

    expected_ciphertext = bytes.fromhex(
        "cea7403d4d606b6e074ec5d3baf39d18"
    )

    expected_tag = bytes.fromhex(
        "d0d1c8a799996bf0265b98b5d48ab919"
    )

    # Supply the published test IV without changing correct.py.
    def fixed_nonce(length):
        assert length == 12
        return nonce

    monkeypatch.setattr("correct.os.urandom", fixed_nonce)

    actual_nonce, ciphertext_and_tag = correct_encrypt(
        key,
        plaintext
    )

    # Verify the nonce.
    assert actual_nonce == nonce

    # Verify ciphertext and authentication tag independently.
    actual_ciphertext = ciphertext_and_tag[:-16]
    actual_tag = ciphertext_and_tag[-16:]

    assert actual_ciphertext == expected_ciphertext
    assert actual_tag == expected_tag

    # Verify authenticated decryption.
    recovered_plaintext = correct_decrypt(
        key,
        actual_nonce,
        ciphertext_and_tag
    )

    assert recovered_plaintext == plaintext
