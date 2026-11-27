"""Response cache (demo fixture, never run or imported).

MD5 is only used to turn a URL into a short cache file name; nothing here is security-relevant.
The scanner can't know that, so it reports it: this is the finding to suppress in the demo.
"""
import hashlib
from pathlib import Path

CACHE_DIR = Path("/tmp/shop-cache")


def cache_file(url):
    name = hashlib.md5(url.encode()).hexdigest()
    return CACHE_DIR / f"{name}.json"
