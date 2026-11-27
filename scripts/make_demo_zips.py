"""Build the three ZIPs used in the demo (docs/demo-script.md).

Usage (from the project root):
    python scripts/make_demo_zips.py              # writes into fixtures/demo/
    python scripts/make_demo_zips.py --out DIR

| ZIP | Built from | Expected result |
|---|---|---|
| shop-fixed.zip | fixtures/demo/shop-fixed/ | completed, 0 findings |
| shop.zip | fixtures/demo/shop-vulnerable/ | completed, 13 findings |
| shop-malicious.zip | shop-vulnerable + an entry `../../../etc/cron.d/shop-update` | rejected, ZIP_PATH_TRAVERSAL |

The ZIPs are generated, never committed (fixtures/demo/*.zip is git-ignored), like the malicious
test ZIPs. They are deterministic (fixed timestamps, sorted entries, "\n" line endings, entries
stored uncompressed), so every laptop builds byte-identical files with the same SHA-256. Entries
are stored rather than deflated because deflate output depends on the zlib build, which differs
between Python installations; stored, the ZIPs are still only about 5 KB. Nothing in them is ever
executed; the malicious entry's content is a harmless comment.
"""
from __future__ import annotations

import argparse
import io
import zipfile
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
DEMO = PROJECT_ROOT / "fixtures" / "demo"
TOP = "corner-shop"  # folder name inside the ZIP, as if the project was zipped from its parent
FIXED_TIME = (2026, 11, 1, 9, 0, 0)
TRAVERSAL_ENTRY = "../../../etc/cron.d/shop-update"
TRAVERSAL_CONTENT = b"# would run every minute if it were extracted outside the upload folder\n"


def _add(zf: zipfile.ZipFile, name: str, data: bytes) -> None:
    info = zipfile.ZipInfo(name, date_time=FIXED_TIME)
    info.compress_type = zipfile.ZIP_STORED  # deflate output varies between zlib builds
    info.external_attr = 0o644 << 16
    zf.writestr(info, data)


def build(source: Path, extra: tuple[tuple[str, bytes], ...] = ()) -> bytes:
    """ZIP bytes of every file under `source`, prefixed with TOP/, plus `extra` raw entries."""
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as zf:
        for path in sorted(p for p in source.rglob("*") if p.is_file()):
            # Normalise line endings so a Windows checkout builds the same bytes as Linux.
            data = path.read_bytes().replace(b"\r\n", b"\n")
            _add(zf, f"{TOP}/{path.relative_to(source).as_posix()}", data)
        for name, data in extra:
            _add(zf, name, data)
    return buffer.getvalue()


def demo_zips() -> dict[str, bytes]:
    return {
        "shop-fixed.zip": build(DEMO / "shop-fixed"),
        "shop.zip": build(DEMO / "shop-vulnerable"),
        "shop-malicious.zip": build(DEMO / "shop-vulnerable", ((TRAVERSAL_ENTRY, TRAVERSAL_CONTENT),)),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build the demo ZIPs.")
    parser.add_argument("--out", type=Path, default=DEMO)
    args = parser.parse_args(argv)
    args.out.mkdir(parents=True, exist_ok=True)
    for name, data in demo_zips().items():
        (args.out / name).write_bytes(data)
        print(f"{name:20} {len(data):>6} bytes")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
