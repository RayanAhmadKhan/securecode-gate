"""Safe look-alikes for PY006 - must produce ZERO findings. Never executed or imported."""
import requests


def fetch(url):
    return requests.get(url, timeout=5)


def fetch_verified(url):
    return requests.get(url, verify=True, timeout=5)


def fetch_private_ca(url):
    return requests.get(url, verify="/etc/ssl/private-ca.pem", timeout=5)


def cache_lookup(cache, key):
    return cache.get(key, verify=None)  # not a TLS flag, and not False


def lookup(mapping, key):
    return mapping.get(key)
