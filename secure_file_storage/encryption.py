"""
encryption.py
AES-256 CBC file encryption/decryption.
Key is loaded from the AES_KEY environment variable (hex-encoded 32 bytes).
Falls back to aes.key file for backward compatibility.
"""

import os
import binascii

from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad
from Crypto.Random import get_random_bytes
from dotenv import load_dotenv

load_dotenv()

KEY_FILE = "aes.key"


def load_or_generate_key() -> bytes:
    """
    Priority:
      1. AES_KEY env var (hex string -> 32 bytes)
      2. aes.key file
      3. Generate fresh key, save to aes.key, print reminder
    """
    env_key = os.getenv("AES_KEY", "")
    if env_key:
        try:
            key = binascii.unhexlify(env_key)
            if len(key) == 32:
                return key
        except (binascii.Error, ValueError):
            pass
        print("[encryption] WARNING: AES_KEY env var is invalid. Falling back to file.")

    if os.path.exists(KEY_FILE):
        with open(KEY_FILE, "rb") as f:
            key = f.read()
        if len(key) == 32:
            return key

    # Generate fresh key
    key = get_random_bytes(32)
    with open(KEY_FILE, "wb") as f:
        f.write(key)
    hex_key = key.hex()
    print("[encryption] WARNING: New AES-256 key generated.")
    print(f"[encryption] Add to .env: AES_KEY={hex_key}")
    return key


def encrypt_file(input_path: str, output_path: str) -> None:
    """
    Encrypt file at input_path -> output_path using AES-256 CBC.
    Format: [16-byte IV][PKCS7-padded ciphertext]
    """
    key = load_or_generate_key()

    with open(input_path, "rb") as f:
        plaintext = f.read()

    cipher = AES.new(key, AES.MODE_CBC)
    ciphertext = cipher.encrypt(pad(plaintext, AES.block_size))

    with open(output_path, "wb") as f:
        f.write(cipher.iv)
        f.write(ciphertext)

    print(f"[encryption] Encrypted -> {output_path}")


def decrypt_file(input_path: str, output_path: str) -> None:
    """
    Decrypt AES-256 CBC file.
    Reads [16-byte IV][ciphertext], writes plaintext to output_path.
    """
    key = load_or_generate_key()

    with open(input_path, "rb") as f:
        iv = f.read(16)
        ciphertext = f.read()

    cipher = AES.new(key, AES.MODE_CBC, iv)
    plaintext = unpad(cipher.decrypt(ciphertext), AES.block_size)

    with open(output_path, "wb") as f:
        f.write(plaintext)

    print(f"[encryption] Decrypted -> {output_path}")
