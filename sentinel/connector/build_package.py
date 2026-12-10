#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2024-2026 Humanbound
"""Build the connector's run-from-package zip for a public release.

The Function App runs on Linux Consumption (Y1) with
``WEBSITE_RUN_FROM_PACKAGE=<url>``. On that plan there is **no** server-side
Oryx build, so the release zip must be build-complete: the function code at the
archive root plus the third-party dependencies pre-installed for the target
runtime (CPython 3.11, manylinux) under ``.python_packages/lib/site-packages``.

The resulting ``dist/connector.zip`` is uploaded as a release asset on this
repo; the Bicep points ``WEBSITE_RUN_FROM_PACKAGE`` at that pinned URL.

Usage:
    python build_package.py            # -> dist/connector.zip
    python build_package.py --out PATH

Deterministic enough for release pinning: file order and timestamps are
normalised so an unchanged tree produces a byte-stable archive.
"""

from __future__ import annotations

import argparse
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent

# Function code shipped in the package (everything the host imports at runtime).
CODE_FILES = [
    "function_app.py",
    "ingest.py",
    "transform.py",
    "hbscan_transform.py",
    "frameworks.py",
    "registration.py",
    "host.json",
    "requirements.txt",
]

# Target runtime for the bundled wheels (Linux Consumption Python 3.11).
PY_VERSION = "3.11"
PLATFORMS = [
    "manylinux2014_x86_64",
    "manylinux_2_17_x86_64",
]
SITE_PACKAGES = Path(".python_packages/lib/site-packages")

# A fixed timestamp so the archive is reproducible (1980-01-01, zip epoch).
ZIP_DATE = (1980, 1, 1, 0, 0, 0)


def _run(cmd: list[str]) -> None:
    print("  $", " ".join(cmd))
    subprocess.run(cmd, check=True)


def _install_deps(staging: Path) -> None:
    target = staging / SITE_PACKAGES
    target.mkdir(parents=True, exist_ok=True)
    req = HERE / "requirements.txt"
    # --platform + --target requires --only-binary=:all: so pip never tries to
    # build a wheel for the host (macOS) platform.
    cmd = [
        sys.executable,
        "-m",
        "pip",
        "install",
        "--no-compile",
        "--only-binary=:all:",
        "--python-version",
        PY_VERSION,
        "--implementation",
        "cp",
        "--target",
        str(target),
        "-r",
        str(req),
    ]
    for p in PLATFORMS:
        cmd += ["--platform", p]
    _run(cmd)


def _copy_code(staging: Path) -> None:
    for name in CODE_FILES:
        src = HERE / name
        if not src.is_file():
            raise SystemExit(f"missing connector file: {src}")
        shutil.copyfile(src, staging / name)


def _zip_dir(staging: Path, out: Path) -> None:
    out.parent.mkdir(parents=True, exist_ok=True)
    def _keep(p: Path) -> bool:
        parts = p.parts
        if "__pycache__" in parts:
            return False
        if p.suffix == ".pyc" or p.name == ".DS_Store":
            return False
        return True

    paths = sorted(p for p in staging.rglob("*") if p.is_file() and _keep(p))
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as zf:
        for p in paths:
            arcname = p.relative_to(staging).as_posix()
            zi = zipfile.ZipInfo(arcname, date_time=ZIP_DATE)
            zi.compress_type = zipfile.ZIP_DEFLATED
            zi.external_attr = 0o644 << 16
            zf.writestr(zi, p.read_bytes())


def build(out: Path) -> Path:
    staging = HERE / "dist" / "_staging"
    if staging.exists():
        shutil.rmtree(staging)
    staging.mkdir(parents=True)
    print("Copying connector code…")
    _copy_code(staging)
    print("Installing Linux cp311 dependencies…")
    _install_deps(staging)
    print(f"Zipping -> {out}")
    _zip_dir(staging, out)
    shutil.rmtree(staging)
    size = out.stat().st_size
    print(f"Built {out} ({size / 1_048_576:.1f} MiB)")
    return out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--out", type=Path, default=HERE / "dist" / "connector.zip")
    args = ap.parse_args(argv)
    build(args.out.resolve())
    return 0


if __name__ == "__main__":
    sys.exit(main())
