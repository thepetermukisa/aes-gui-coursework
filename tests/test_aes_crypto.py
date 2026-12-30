"""Unit tests for the simplified AES-GCM crypto engine (aes_crypto.py)."""

import base64
import unittest

from aes_crypto import decrypt_text, encrypt_text, generate_key, prepare_key


class TestAESCrypto(unittest.TestCase):
    def test_encrypt_and_decrypt_roundtrip(self) -> None:
        key = generate_key()
        messages = [
            "Hello AES-GCM!",
            "Multi-line\nUnicode message: café, 🔐",
            "A" * 500,
        ]
        for msg in messages:
            ct = encrypt_text(msg, key)
            self.assertNotEqual(ct, msg)
            self.assertEqual(decrypt_text(ct, key), msg)

    def test_128_bit_minimum_enforced(self) -> None:
        with self.assertRaises(ValueError):
            prepare_key("short_key")  # 9 bytes = 72 bits (< 128 bits)

        # Exactly 16 bytes (128 bits) succeeds and hashes to 32-byte AES-256 key
        derived = prepare_key("1234567890abcdef")
        self.assertEqual(len(derived), 32)

    def test_unique_nonce_each_encryption(self) -> None:
        key = generate_key()
        ct1 = encrypt_text("Same message", key)
        ct2 = encrypt_text("Same message", key)
        self.assertNotEqual(ct1, ct2)

    def test_wrong_key_rejected(self) -> None:
        key1 = generate_key()
        key2 = generate_key()
        ct = encrypt_text("Secret data", key1)
        with self.assertRaises(ValueError):
            decrypt_text(ct, key2)

    def test_tampered_ciphertext_rejected(self) -> None:
        key = generate_key()
        ct = encrypt_text("Transfer $100", key)
        raw = bytearray(base64.b64decode(ct))
        raw[-1] ^= 0x01  # Flip 1 bit in ciphertext
        tampered = base64.b64encode(bytes(raw)).decode("ascii")

        with self.assertRaises(ValueError):
            decrypt_text(tampered, key)

    def test_empty_and_invalid_inputs_rejected(self) -> None:
        key = generate_key()
        with self.assertRaises(ValueError):
            encrypt_text("", key)
        with self.assertRaises(ValueError):
            decrypt_text("", key)
        with self.assertRaises(ValueError):
            decrypt_text("not-valid-base64!!!", key)


if __name__ == "__main__":
    unittest.main(verbosity=2)
