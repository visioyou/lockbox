import os
import tempfile
import unittest

from lockbox.core import (
    MAGIC,
    LockboxError,
    decrypt_bytes,
    decrypt_file,
    encrypt_bytes,
    encrypt_file,
)

PASSWORD = "correct horse battery staple"


class TestBytes(unittest.TestCase):
    def test_round_trip(self):
        data = b"Attack at dawn. Bring coffee.\n" * 100
        blob = encrypt_bytes(data, PASSWORD)
        self.assertTrue(blob.startswith(MAGIC))
        self.assertNotIn(b"Attack at dawn", blob)
        self.assertEqual(decrypt_bytes(blob, PASSWORD), data)

    def test_empty_file(self):
        blob = encrypt_bytes(b"", PASSWORD)
        self.assertEqual(decrypt_bytes(blob, PASSWORD), b"")

    def test_binary_data(self):
        data = bytes(range(256)) * 40
        self.assertEqual(decrypt_bytes(encrypt_bytes(data, PASSWORD), PASSWORD), data)

    def test_wrong_password_rejected(self):
        blob = encrypt_bytes(b"secret", PASSWORD)
        with self.assertRaises(LockboxError):
            decrypt_bytes(blob, "wrong password")

    def test_tampered_ciphertext_rejected(self):
        blob = bytearray(encrypt_bytes(b"secret", PASSWORD))
        blob[-1] ^= 0x01
        with self.assertRaises(LockboxError):
            decrypt_bytes(bytes(blob), PASSWORD)

    def test_tampered_header_rejected(self):
        blob = bytearray(encrypt_bytes(b"secret", PASSWORD))
        blob[10] ^= 0x01  # inside the salt
        with self.assertRaises(LockboxError):
            decrypt_bytes(bytes(blob), PASSWORD)

    def test_same_plaintext_encrypts_differently(self):
        # Random salt and nonce: two encryptions must not match.
        self.assertNotEqual(
            encrypt_bytes(b"secret", PASSWORD), encrypt_bytes(b"secret", PASSWORD)
        )

    def test_not_a_lockbox_file(self):
        with self.assertRaises(LockboxError):
            decrypt_bytes(b"this is just a plain text file, honestly", PASSWORD)

    def test_empty_password_rejected(self):
        with self.assertRaises(LockboxError):
            encrypt_bytes(b"secret", "")


class TestFiles(unittest.TestCase):
    def test_file_round_trip(self):
        with tempfile.TemporaryDirectory() as tmp:
            src = os.path.join(tmp, "notes.txt")
            enc = src + ".lockbox"
            out = os.path.join(tmp, "notes.out.txt")
            with open(src, "wb") as fh:
                fh.write(b"Lecture notes, week 7.\n")
            encrypt_file(src, enc, PASSWORD)
            decrypt_file(enc, out, PASSWORD)
            with open(out, "rb") as fh:
                self.assertEqual(fh.read(), b"Lecture notes, week 7.\n")


if __name__ == "__main__":
    unittest.main()
