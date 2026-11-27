"""Login helpers (demo fixture: deliberately vulnerable, never run or imported)."""
import hashlib


def hash_password(password):
    return hashlib.md5(password.encode()).hexdigest()


def check_password(password, stored_hash):
    return hash_password(password) == stored_hash
