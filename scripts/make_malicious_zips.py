"""Generate the malicious / edge-case ZIP uploads used by the upload security tests (T4, T5).

Usage (from the project root):
    python scripts/make_malicious_zips.py              # writes into fixtures/malicious_zips/
    python scripts/make_malicious_zips.py --out DIR

The ZIPs are GENERATED, never committed (fixtures/malicious_zips/ is git-ignored), so the repo
holds no binary attack files. All content is harmless: comments, zeros, `x = 1`, and seeded
pseudo-random bytes. Nothing here is ever executed.

Each case lists the stable error code the upload API must return (docs/contracts.md).
"""
from __future__ import annotations

import argparse
import random
import stat
import sys
import zipfile
from dataclasses import dataclass
from io import BytesIO
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_OUT = PROJECT_ROOT / "fixtures" / "malicious_zips"

MB = 1024 * 1024
MAX_ZIP_BYTES = 10 * MB  # contract limits, kept in sync with backend/app/config.py defaults
MAX_UNCOMPRESSED_BYTES = 50 * MB
MAX_ENTRIES = 2000
MAX_RATIO = 100

HARMLESS_PY = b"def add(a, b):\n    return a + b\n"


@dataclass(frozen=True)
class Case:
    filename: str
    expected_code: str | None  # None = must be accepted
    expected_status: int
    description: str


CASES: dict[str, Case] = {
    "zip_bomb": Case("zip_bomb.zip", "ZIP_BOMB_SUSPECTED", 400,
                     "20 MB of zeros in one entry, ~1000:1 compression (limit 100:1), total under 50 MB"),
    "uncompressed_too_large": Case("uncompressed_too_large.zip", "UPLOAD_TOO_LARGE", 413,
                                   "6 entries of 10 MB each (60 MB total, limit 50 MB), each ~40:1"),
    "path_traversal": Case("path_traversal.zip", "ZIP_PATH_TRAVERSAL", 400,
                           "entry named ../../evil.py"),
    "absolute_path": Case("absolute_path.zip", "ZIP_PATH_TRAVERSAL", 400,
                          "entry named /tmp/evil.py"),
    "drive_letter": Case("drive_letter.zip", "ZIP_PATH_TRAVERSAL", 400,
                         "entry named C:/Windows/evil.py"),
    "symlink": Case("symlink.zip", "ZIP_SYMLINK", 400,
                    "entry with Unix symlink mode pointing at /etc/passwd"),
    "too_many_files": Case("too_many_files.zip", "ZIP_TOO_MANY_FILES", 400,
                           "2,500 tiny .py files (limit 2,000)"),
    "oversized": Case("oversized.zip", "UPLOAD_TOO_LARGE", 413,
                      "10.5 MB stored (incompressible) ZIP (limit 10 MB)"),
    "renamed_txt": Case("renamed_txt.zip", "UPLOAD_NOT_ZIP", 415,
                        "plain text file renamed to .zip (no PK magic bytes)"),
    "corrupt": Case("corrupt.zip", "ZIP_CORRUPT", 400,
                    "starts with PK\\x03\\x04 but is truncated (no central directory)"),
    "no_supported_files": Case("no_supported_files.zip", "NO_SUPPORTED_FILES", 400,
                               "only README.md, data.json and notes.txt"),
    "valid_control": Case("valid_control.zip", None, 201,
                          "small valid project (control case that must be accepted)"),
}


def _write(zf: zipfile.ZipFile, name: str, data: bytes, compress: int = zipfile.ZIP_DEFLATED) -> None:
    # ZipInfo keeps the name exactly as given (writestr would not sanitise it either);
    # that is the point: these names are what an attacker would send.
    info = zipfile.ZipInfo(name, date_time=(2026, 1, 1, 0, 0, 0))
    info.compress_type = compress
    info.external_attr = (stat.S_IFREG | 0o644) << 16
    zf.writestr(info, data)


def _zip_bytes(entries: list[tuple[str, bytes]], compress: int = zipfile.ZIP_DEFLATED) -> bytes:
    buffer = BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=compress, compresslevel=9 if compress else None) as zf:
        for name, data in entries:
            _write(zf, name, data, compress)
    return buffer.getvalue()


def _semi_compressible(size: int, seed: int) -> bytes:
    """Bytes that compress ~40:1: every 4 KB block is 100 random bytes then zeros."""
    rng = random.Random(seed)
    block = 4096
    out = bytearray()
    while len(out) < size:
        out += rng.randbytes(100) + bytes(block - 100)
    return bytes(out[:size])


def build_case(key: str) -> bytes:
    if key == "zip_bomb":
        return _zip_bytes([("app.py", HARMLESS_PY), ("padding.py", b"#" + b"0" * (20 * MB))])
    if key == "uncompressed_too_large":
        entries = [("app.py", HARMLESS_PY)]
        entries += [(f"data/blob{i}.py", _semi_compressible(10 * MB, seed=i)) for i in range(6)]
        return _zip_bytes(entries)
    if key == "path_traversal":
        return _zip_bytes([("app.py", HARMLESS_PY), ("../../evil.py", b"x = 1\n")])
    if key == "absolute_path":
        return _zip_bytes([("app.py", HARMLESS_PY), ("/tmp/evil.py", b"x = 1\n")])
    if key == "drive_letter":
        return _zip_bytes([("app.py", HARMLESS_PY), ("C:/Windows/evil.py", b"x = 1\n")])
    if key == "symlink":
        buffer = BytesIO()
        with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            _write(zf, "app.py", HARMLESS_PY)
            link = zipfile.ZipInfo("link.py", date_time=(2026, 1, 1, 0, 0, 0))
            link.create_system = 3  # Unix, so the mode bits are meaningful
            link.external_attr = (stat.S_IFLNK | 0o777) << 16
            zf.writestr(link, b"/etc/passwd")  # a symlink's content is its target path
        return buffer.getvalue()
    if key == "too_many_files":
        return _zip_bytes([(f"pkg/f{i:04d}.py", b"x = 1\n") for i in range(2500)])
    if key == "oversized":
        rng = random.Random(1234)
        return _zip_bytes(
            [("app.py", HARMLESS_PY), ("assets/blob.bin", rng.randbytes(MAX_ZIP_BYTES + MB // 2))],
            compress=zipfile.ZIP_STORED,
        )
    if key == "renamed_txt":
        return b"This is a plain text file that was renamed to .zip.\n" * 20
    if key == "corrupt":
        valid = _zip_bytes([("app.py", HARMLESS_PY * 50), ("util.py", HARMLESS_PY * 50)])
        return valid[: len(valid) // 2]  # keeps the PK\x03\x04 header, loses the central directory
    if key == "no_supported_files":
        return _zip_bytes(
            [("README.md", b"# Docs only\n"), ("data.json", b'{"a": 1}\n'), ("notes.txt", b"hello\n")]
        )
    if key == "valid_control":
        return _zip_bytes([("app/main.py", HARMLESS_PY), ("web/app.js", b"const x = 1;\n")])
    raise KeyError(key)


def generate(out_dir: Path | str = DEFAULT_OUT) -> dict[str, Path]:
    """Write every case into `out_dir`; returns {case key: path}."""
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    paths = {}
    for key, case in CASES.items():
        path = out / case.filename
        path.write_bytes(build_case(key))
        paths[key] = path
    return paths


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT, help="output directory")
    args = parser.parse_args(argv)
    for key, path in generate(args.out).items():
        case = CASES[key]
        expected = case.expected_code or "accepted"
        print(f"{path.name:<28} {path.stat().st_size:>10,} bytes  -> {expected}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
