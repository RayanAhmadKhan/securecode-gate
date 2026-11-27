"""Nightly maintenance (demo fixture, never run or imported)."""
import subprocess


def clear_old_cache():
    # A constant command: low risk, reported with low confidence.
    subprocess.run("find /tmp/shop-cache -mtime +7 -delete", shell=True, check=False)
