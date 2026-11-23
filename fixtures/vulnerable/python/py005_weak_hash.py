"""PY005 positives: MD5/SHA-1.

Test fixture only - never executed or imported. `# expect: <RULE>` marks each line the
engine must report.
"""
import hashlib


def hash_password(password):
    return hashlib.md5(password.encode()).hexdigest()  # expect: PY005


def store_user(name, pwd):
    digest = hashlib.sha1(pwd.encode())  # expect: PY005
    return name, digest.hexdigest()


def file_fingerprint(data):
    return hashlib.md5(data).hexdigest()  # expect: PY005


def legacy_token(value):
    hasher = hashlib.new("sha1")  # expect: PY005
    hasher.update(value)
    return hasher.hexdigest()
