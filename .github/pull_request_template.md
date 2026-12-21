## What does this change?

<!-- Link related issues: "Fixes #123" / "Adds signature for #45" -->

## Type

- [ ] Signature / YARA rule
- [ ] False-positive fix (allowlist or rule change)
- [ ] Code
- [ ] Documentation

## Checklist

- [ ] `cargo fmt --all` and `cargo clippy --all-targets -- -D warnings` are clean (code changes)
- [ ] `cargo test --all-targets` passes (code changes)
- [ ] New behavior has tests

**For signatures and rules**

- [ ] `openav rules validate rules` passes and `python scripts/validate_signatures.py` passes
- [ ] The rule matches the referenced sample(s) (hash listed in the rule's `sample` meta or the CSV `source` column)
- [ ] I scanned clean software (e.g. `C:\Windows\System32`, `C:\Program Files`, `/usr/bin`) with the rule and it did **not** match
- [ ] No malware samples or working download links are included
- [ ] I did not edit `signatures/manifest.json` (CI regenerates it)
