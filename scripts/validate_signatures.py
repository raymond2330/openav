#!/usr/bin/env python3
"""Checks the hash signature and allowlist CSV files (CI runs this on every pull request).

Checks: valid SHA-256, non-empty names without commas, known severities, no duplicate
hashes, and no hash that is both a signature and allowlisted.
YARA rules are validated separately with `openav rules validate rules/`.

Usage:  python scripts/validate_signatures.py
Standard library only.
"""

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SHA256 = re.compile(r"^[0-9a-fA-F]{64}$")
SEVERITIES = {"low", "medium", "high", "critical"}


def data_lines(path):
    """Yields (line_number, fields) for each non-comment, non-header line."""
    for number, raw in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#") or line.lower().startswith("sha256,"):
            continue
        yield number, [field.strip() for field in line.split(",")]


def main():
    errors = []
    signatures = {}

    for path in sorted((ROOT / "signatures" / "hashes").rglob("*.csv")):
        for number, fields in data_lines(path):
            where = f"{path.relative_to(ROOT)}:{number}"
            if len(fields) < 2 or len(fields) > 5:
                errors.append(f"{where}: expected sha256,name,severity,source,added")
                continue
            sha, name = fields[0].lower(), fields[1]
            if not SHA256.match(sha):
                errors.append(f"{where}: '{fields[0]}' is not a SHA-256")
            if not name:
                errors.append(f"{where}: missing threat name")
            if len(fields) > 2 and fields[2] and fields[2].lower() not in SEVERITIES:
                errors.append(f"{where}: unknown severity '{fields[2]}'")
            if sha in signatures:
                errors.append(f"{where}: duplicate of {signatures[sha]}")
            signatures[sha] = where

    allowlist = ROOT / "signatures" / "allowlist.csv"
    if allowlist.is_file():
        for number, fields in data_lines(allowlist):
            where = f"{allowlist.relative_to(ROOT)}:{number}"
            sha = fields[0].lower()
            if not SHA256.match(sha):
                errors.append(f"{where}: '{fields[0]}' is not a SHA-256")
            elif sha in signatures:
                errors.append(f"{where}: hash is also a signature at {signatures[sha]}")

    for error in errors:
        print(f"ERROR {error}")
    print(f"{len(signatures)} hash signatures checked, {len(errors)} problems")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
