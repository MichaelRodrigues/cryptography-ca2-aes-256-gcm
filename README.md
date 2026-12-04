# AES-256-GCM Nonce Reuse Demonstration

## 1. Project Overview

This project implements and evaluates AES-256-GCM authenticated encryption. It contains a correct implementation, a deliberately flawed variant that reuses a fixed nonce, and an attack demonstrating the resulting confidentiality compromise.

The project uses the Python `cryptography` library for cryptographic operations. Cryptographic primitives are not implemented manually.

## 2. Project Structure

- `correct.py` – Correct AES-256-GCM encryption and authenticated decryption.
- `flawed.py` – Deliberately vulnerable implementation using a fixed nonce.
- `attack.py` – Demonstrates plaintext recovery caused by nonce reuse.
- `tests/test_protocol.py` – Automated tests covering encryption, authentication, the attack and a published test vector.
- `requirements.txt` – Pinned Python dependencies.

## 3. Protocol Design

The implementation uses AES-256-GCM, an authenticated encryption with associated data (AEAD) scheme.

The correct implementation uses:
- 256-bit encryption keys.
- Randomly generated 96-bit nonces.
- 128-bit authentication tags.
- Optional associated authenticated data (AAD).

The nonce must not be reused with the same key. Random generation makes collisions unlikely, but does not guarantee absolute uniqueness.

GCM authentication protects the ciphertext and associated data against unauthorised modification, provided its security requirements are respected. It does not independently establish the real-world identity of the sender or provide non-repudiation.

## 4. Threat Model

The demonstration assumes an attacker can observe two encrypted messages and knows the plaintext of one of them.

The attacker does not possess the encryption key. The flawed implementation allows recovery of the other plaintext when both messages use the same key and nonce.

The controlled demonstration uses equal-length plaintexts and simulates encryption and recovery within a single execution of the attack script.

## 5. Deliberately Flawed Implementation

The flawed variant uses a constant 96-bit nonce for every encryption operation performed with the same key.

This violates the nonce uniqueness requirement of AES-GCM. Reusing the nonce causes the counter-mode encryption keystream to repeat, compromising confidentiality and undermining authentication security.

## 6. Attack Demonstration

For two messages encrypted using the same key and nonce:

`C1 XOR C2 = P1 XOR P2`

When the attacker knows the first plaintext, the second can be recovered:

`P2 = C1 XOR C2 XOR P1`

The attack script removes the 16-byte authentication tags before applying the XOR operation.

The recovery function does not require the encryption key. It uses the known plaintext, nonce values and ciphertexts.

The experiment demonstrates confidentiality loss. It does not implement authentication-tag forgery.

## 7. Installation

Python 3.14.7 was used during development.

Create and activate a virtual environment:

```bash
python -m venv .venv
source .venv/bin/activate
```

Install the dependencies:

```bash
python -m pip install -r requirements.txt
```

## 8. Running the Experiments

Run the attack against the deliberately flawed implementation:

```bash
python attack.py --implementation flawed
```

Expected behaviour:
- Both nonce values are identical.
- The target plaintext is recovered.
- The attack reports successful recovery.

Run the same attack against the correct implementation:

```bash
python attack.py --implementation correct
```

Expected behaviour:
- The randomly generated nonce values are different in the demonstration.
- The recovery function rejects the mismatched nonces.
- Plaintext recovery is blocked.

The script also measures the execution time of the plaintext-recovery function. This measurement excludes encryption, key generation and Python startup.

## 9. Automated Testing

Run the complete test suite:

```bash
python -m pytest -v
```

The six tests cover:

1. Correct encryption, decryption and nonce generation.
2. Rejection of modified ciphertext and incorrect AAD.
3. Fixed nonce reuse in the flawed implementation.
4. Successful plaintext recovery using the flawed implementation.
5. Failure of the same recovery attack against the correct implementation.
6. Independent AES-256-GCM known-answer verification using the published Test Case 14 values.

The known-answer test checks the expected ciphertext and authentication tag and verifies decryption. It uses a test-specific nonce without changing the production encryption interface.

The test-vector check is informal implementation verification, not formal NIST CAVP validation.

## 10. Limitations

The correct implementation uses random nonce generation. A production deployment would require an appropriate nonce-management strategy that satisfies the uniqueness requirements of NIST SP 800-38D.

The attack demonstration requires two ciphertexts encrypted under the same key and nonce, a known plaintext and equal-length messages. It demonstrates confidentiality compromise but does not implement tag forgery.

The project does not attempt to defend against compromised keys, replay attacks, side-channel attacks or operating-system compromise.

The implementations are intended exclusively for controlled educational experimentation and should not be used to protect real information.

## References

National Institute of Standards and Technology (NIST) (2007) *Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode (GCM) and GMAC*. Special Publication 800-38D. Available at: https://doi.org/10.6028/NIST.SP.800-38D

National Institute of Standards and Technology (NIST) (n.d.) *Cryptographic Algorithm Validation Program: Testing of Block Cipher Modes*. Available at: https://csrc.nist.gov/Projects/cryptographic-algorithm-validation-program/cavp-testing-block-cipher-modes