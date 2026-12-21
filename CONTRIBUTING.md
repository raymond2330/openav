# Contributing to OpenAV

Thanks for helping! There are three main ways to contribute:

1. **Detections** — hashes and YARA rules ([docs/community-signatures.md](docs/community-signatures.md)).
2. **Reports** — malware samples' hashes and false positives through the issue forms.
3. **Code and docs** — see below.

Please follow the [Code of Conduct](CODE_OF_CONDUCT.md). Security vulnerabilities in
OpenAV itself go through [SECURITY.md](SECURITY.md), not public issues.

## Ground rules

* **Never commit malware samples**, live download links or real credentials.
* **Verify, don't assume.** Run the code and tests; for detection changes, show that the
  change detects what it should *and* does not flag clean software.
* **Fix root causes.** If a workaround is unavoidable, mark it `// TODO: Root cause fix`
  with an explanation.
* **Readable code over clever code.** Small functions with one responsibility, meaningful
  names, comments for non-obvious decisions. A reviewer should understand a change in
  15 minutes.
* **Rust first.** C++ only where Rust is not practical (platform SDKs, existing C++
  libraries) — document why, and keep a Rust reference implementation with equality tests
  where possible (see `native/`).

## Development setup

See [docs/building.md](docs/building.md). Before opening a pull request:

```bash
cargo fmt --all
cargo clippy --all-targets -- -D warnings
cargo test --all-targets
cargo test --all-targets --no-default-features
```

For heuristic or rule changes, also run a report-only false-positive check on clean
software and mention the result in the PR:

```bash
openav scan C:\Windows\System32 "C:\Program Files" --action report
```

## Adding dependencies

Every dependency is attack surface in a security product. Before adding one:

* it is published on the official registry (crates.io / PyPI / npm) and actively maintained;
* check its issue tracker and [RustSec](https://rustsec.org/advisories/) for known problems;
* prefer widely used crates and stable releases; avoid git dependencies;
* explain in the PR why it is needed and what you checked.

## Pull requests

* One topic per PR; link the issue it addresses.
* Add tests for new behavior and regression tests for bug fixes (see the existing
  `Regression:` tests in `src/scanner/heuristic_scanner.rs` for examples).
* Update documentation (README, `docs/`, code comments) when behavior changes.
* Add a line to `CHANGELOG.md` under *Unreleased*.

## Tests that involve "malware"

Tests must never write real malware or the EICAR string to disk — other antivirus
products on contributors' machines will delete the files and break the build. Use
`selftest::eicar_test_bytes()` with in-memory scanning, or a custom test rule with a
unique marker string (see `tests/engine.rs`). Split strings that would match OpenAV's own
rules so the source files themselves stay clean.
