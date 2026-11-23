"""Safe look-alikes for PY005 - must produce ZERO findings. Never executed or imported."""
import hashlib


def hash_password(password, salt):
    return hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 600_000)


def checksum(data):
    return hashlib.sha256(data).hexdigest()


def legacy_etag(data):
    return hashlib.md5(data, usedforsecurity=False).hexdigest()


def modern(data):
    return hashlib.new("sha256", data).hexdigest()


def blake(data):
    return hashlib.blake2b(data).hexdigest()


algorithm_name = "md5"  # a string, not a call
