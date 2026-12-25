#!/usr/bin/env python3
"""Build a standards-compliant Elastic Fleet integration .zip package."""

from __future__ import annotations

import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PKG_DIR = ROOT / "package"
DIST_DIR = ROOT / "dist"
PACKAGE_NAME = "remmap_ai_security"
VERSION = "0.1.0"


def build_zip(out_dir: Path = DIST_DIR) -> Path:
    out_dir.mkdir(parents=True, exist_ok=True)
    archive_path = out_dir / f"{PACKAGE_NAME}-{VERSION}.zip"
    with zipfile.ZipFile(archive_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for path in sorted(PKG_DIR.rglob("*")):
            if path.is_dir():
                continue
            if any(part.startswith(".") for part in path.relative_to(PKG_DIR).parts):
                continue
            arcname = f"{PACKAGE_NAME}-{VERSION}/{path.relative_to(PKG_DIR).as_posix()}"
            zf.write(path, arcname)
    return archive_path


if __name__ == "__main__":
    out = build_zip()
    print(f"Built {out} ({out.stat().st_size} bytes)")
