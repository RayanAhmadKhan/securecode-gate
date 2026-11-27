"""Login helpers, fixed (demo fixture, never run or imported)."""
import hashlib
import hmac
import os

ITERATIONS = 600_000


def hash_password(password, salt=None):
    salt = salt or os.urandom(16)
    digest = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, ITERATIONS)
    return salt.hex() + ":" + digest.hex()


def check_password(password, stored):
    salt_hex, _ = stored.split(":")
    return hmac.compare_digest(hash_password(password, bytes.fromhex(salt_hex)), stored)
