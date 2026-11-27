"""Response cache, fixed (demo fixture, never run or imported)."""
import hashlib
from pathlib import Path

CACHE_DIR = Path("/tmp/shop-cache")


def cache_file(url):
    name = hashlib.sha256(url.encode()).hexdigest()
    return CACHE_DIR / f"{name}.json"
