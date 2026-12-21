#!/usr/bin/env python3
"""Regenerates signatures/manifest.json from the files in rules/ and signatures/.

The manifest lists every signature file with its SHA-256 so clients can verify
downloads. The version only changes when the file set or a file's content changes,
so running this script repeatedly is safe (CI runs it on every push to main).

Usage:  python scripts/build_manifest.py [--check]
        --check  exit with status 1 if the manifest is out of date (no changes written)

Standard library only.
"""

import argparse
import datetime
import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
MANIFEST = ROOT / "signatures" / "manifest.json"
MODELS_LIST = ROOT / "signatures" / "models.json"


def signature_files():
    """Yields repository-relative paths of all files clients should download."""
    patterns = [
        ("rules", "*.yar"),
        ("rules", "*.yara"),
        ("signatures/hashes", "*.csv"),
    ]
    found = set()
    for folder, pattern in patterns:
        base = ROOT / folder
        if base.is_dir():
            found.update(p for p in base.rglob(pattern) if p.is_file())
    allowlist = ROOT / "signatures" / "allowlist.csv"
    if allowlist.is_file():
        found.add(allowlist)
    return sorted(p.relative_to(ROOT).as_posix() for p in found)


def sha256_of(path):
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 16), b""):
            digest.update(chunk)
    return digest.hexdigest()


def load_models():
    """Optional signatures/models.json: [{"path": "models/x.onnx", "url": "https://...", "sha256": "..."}]."""
    if not MODELS_LIST.is_file():
        return []
    models = json.loads(MODELS_LIST.read_text(encoding="utf-8"))
    for model in models:
        if not model.get("url", "").startswith("https://"):
            sys.exit(f"models.json: {model.get('path')} must have an https:// url")
        if not model.get("path", "").startswith("models/"):
            sys.exit(f"models.json: {model.get('path')} must be inside models/")
    return models


def build(previous):
    files = []
    for relative in signature_files():
        path = ROOT / relative
        # Normalise line endings so Windows checkouts produce the same hashes as
        # raw.githubusercontent.com (which serves the LF version stored in git).
        content = path.read_bytes().replace(b"\r\n", b"\n")
        files.append({
            "path": relative,
            "sha256": hashlib.sha256(content).hexdigest(),
            "size": len(content),
        })
    models = load_models()

    unchanged = previous is not None and previous.get("files") == files and previous.get("models", []) == models
    if unchanged:
        return previous

    now = datetime.datetime.now(datetime.timezone.utc)
    stamp = int(now.strftime("%Y%m%d%H%M"))
    old_version = previous.get("version", 0) if previous else 0
    return {
        "version": max(stamp, old_version + 1),
        "generated_at": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "files": files,
        "models": models,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--check", action="store_true", help="fail if the manifest is out of date")
    args = parser.parse_args()

    previous = None
    if MANIFEST.is_file():
        previous = json.loads(MANIFEST.read_text(encoding="utf-8"))
    manifest = build(previous)

    if manifest is previous:
        print(f"manifest is up to date (version {manifest['version']}, {len(manifest['files'])} files)")
        return 0
    if args.check:
        print("signatures/manifest.json is out of date: run python scripts/build_manifest.py")
        return 1

    MANIFEST.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8", newline="\n")
    print(f"wrote manifest version {manifest['version']} with {len(manifest['files'])} files")
    return 0


if __name__ == "__main__":
    sys.exit(main())
