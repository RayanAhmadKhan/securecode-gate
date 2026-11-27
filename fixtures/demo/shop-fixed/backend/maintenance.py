"""Nightly maintenance, fixed (demo fixture, never run or imported)."""
import time
from pathlib import Path

CACHE_DIR = Path("/tmp/shop-cache")
WEEK = 7 * 24 * 3600


def clear_old_cache():
    cutoff = time.time() - WEEK
    for path in CACHE_DIR.glob("*.json"):
        if path.stat().st_mtime < cutoff:
            path.unlink(missing_ok=True)
