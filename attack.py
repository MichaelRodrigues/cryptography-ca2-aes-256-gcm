
import argparse
import time

from correct import (
    generate_key as generate_correct_key,
    encrypt as correct_encrypt,
)

from flawed import (
    generate_key as generate_flawed_key,
    encrypt as flawed_encrypt,
)


TAG_LENGTH = 16


def xor_bytes(first: bytes, second: bytes) -> bytes:
    """XOR two byte sequences of equal length."""
    if len(first) != len(second):
        raise ValueError("Both inputs must have equal length.")

    return bytes(a ^ b for a, b in zip(first, second))


def recover_plaintext(
    known_plaintext: bytes,
    known_nonce: bytes,
    known_ciphertext: bytes,
    target_nonce: bytes,
    target_ciphertext: bytes
) -> bytes:
    """
    Recover another plaintext when AES-GCM reuses a key and nonce.
    The encryption key is not required by this function.
    """

    if known_nonce != target_nonce:
        raise ValueError("The nonces are not identical.")

    known_body = known_ciphertext[:-TAG_LENGTH]
    target_body = target_ciphertext[:-TAG_LENGTH]

    if len(known_body) != len(known_plaintext):
        raise ValueError("Known plaintext length does not match.")

    if len(target_body) != len(known_body):
        raise ValueError("Plaintexts must have equal lengths.")

    keystream = xor_bytes(known_body, known_plaintext)

    return xor_bytes(target_body, keystream)


def main():
    parser = argparse.ArgumentParser(
        description="Demonstrate the AES-GCM nonce reuse attack."
    )

    parser.add_argument(
        "--implementation",
        choices=["correct", "flawed"],
        required=True,
        help="Select which implementation to attack."
    )

    args = parser.parse_args()

    if args.implementation == "flawed":
        key = generate_flawed_key()
        encrypt = flawed_encrypt
    else:
        key = generate_correct_key()
        encrypt = correct_encrypt

    known_plaintext = b"Meet me at the old bridge"
    target_plaintext = b"Send the funds to account"

    known_nonce, known_ciphertext = encrypt(key, known_plaintext)
    target_nonce, target_ciphertext = encrypt(key, target_plaintext)

    print("=== AES-GCM Nonce Reuse Attack ===")
    print("Implementation:", args.implementation)

    print("\nKnown nonce:", known_nonce.hex())
    print("Target nonce:", target_nonce.hex())
    print("Nonce values identical:", known_nonce == target_nonce)

    print("\nKnown plaintext:", known_plaintext.decode())

    start_time = time.perf_counter()

    recovered = recover_plaintext(
        known_plaintext,
        known_nonce,
        known_ciphertext,
        target_nonce,
        target_ciphertext
    )

    recovery_time = time.perf_counter() - start_time

    print(
        f"Plaintext recovery computation: {recovery_time:.9f} seconds"
    )

    try:
        recovered = recover_plaintext(
            known_plaintext,
            known_nonce,
            known_ciphertext,
            target_nonce,
            target_ciphertext
        )

        print("Recovered plaintext:", recovered.decode())

        success = recovered == target_plaintext

        print(
            "\nTarget plaintext recovered successfully:",
            success
        )

        if args.implementation == "correct" or not success:
            raise SystemExit(1)

    except ValueError as error:
        print("\nAttack blocked:", error)

        if args.implementation == "flawed":
            raise SystemExit(1)

        print("Plaintext recovery blocked successfully: True")

    print("\nEncryption key supplied to recovery function: No")


if __name__ == "__main__":
    main()
