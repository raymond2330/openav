# Community signatures

OpenAV has no paid cloud. Instead, this GitHub repository *is* the threat-intelligence
service: users report through issues, contributors add detections through pull requests,
and every installation downloads merged changes.

## For users

* **Report malware or a missed detection:** *Report* in the app, or `openav report <id>` /
  `openav report --file <path>`. Your browser opens a pre-filled issue containing only the
  SHA-256, file name, detection name, OpenAV version and OS. Review and submit it.
* **Report a false positive:** *Not a virus* in the app, or `openav report <id> --false-positive`.
  Meanwhile, *Restore & allow* (`openav quarantine restore <id> --allow`) fixes it locally.
* **Get updates:** *Update signatures* in the app, or `openav update`.

**Never upload malware files to issues, discussions or pull requests.** Hashes are enough to
look samples up on public services such as [VirusTotal](https://www.virustotal.com) or
[MalwareBazaar](https://bazaar.abuse.ch).

## For contributors

### Adding a hash

Add a line to `signatures/hashes/community.csv`:

```csv
<sha256>,Trojan.Win32.FamilyName,high,https://github.com/raymond2330/openav/issues/123,2026-12-20
```

Evidence required in the pull request: a link to the issue plus at least one public
analysis (e.g. VirusTotal with multiple engines agreeing, or a sandbox report).

### Adding a YARA rule

Add `rules/community/<family>.yar` following [`rules/README.md`](../rules/README.md). Rules
detect *families* (many variants), so they are more valuable than single hashes — but they
must be tested against clean software.

### Fixing a false positive

* Hash-based: remove the line, or add the clean file's hash to `signatures/allowlist.csv`.
* Rule-based: make the rule more specific (preferred) or lower its severity.

### Checks

```bash
python scripts/validate_signatures.py
openav rules validate rules
```

CI runs both. Do **not** edit `signatures/manifest.json`; it is regenerated after merge.

## For maintainers

### Review checklist

* Evidence links are real and the hash matches the evidence.
* Rules are specific (no single short strings), tested against clean files, and use
  `high`/`critical` only for unambiguous family detections.
* No sample files or live download links anywhere in the PR.

### What happens after merge

`.github/workflows/signatures-manifest.yml` validates the signatures, runs
`scripts/build_manifest.py` and commits the updated `signatures/manifest.json` to `main`.

If `main` is protected so that the workflow cannot push, either allow
`github-actions[bot]` to bypass the rule, or run `python scripts/build_manifest.py`
yourself and commit the manifest as part of the pull request.

### Repository setup checklist

1. Create the repository (default name used by the app: `raymond2330/openav`; if you use
   another name, change `DEFAULT_COMMUNITY_REPO` in `src/utils/config.rs` and the URLs in
   `README.md`, `Cargo.toml` and `.github/ISSUE_TEMPLATE/config.yml`).
2. Settings → General → Features: enable **Issues** and **Discussions**.
3. Discussions: create a category **Threat intelligence** (slug `threat-intelligence`).
4. Labels: `malware-report`, `false-positive`, `needs-triage`, `threat-intel` (the issue
   forms apply them).
5. Settings → Code security: enable **Private vulnerability reporting** (used by
   `SECURITY.md`).
6. Settings → Actions → General → Workflow permissions: **Read and write** (for the
   manifest workflow and releases).

## Update protocol (technical)

1. Download `signatures/manifest.json` from `raw.githubusercontent.com/<repo>/<branch>/`.
2. If its `version` is not newer than the active set, stop.
3. Download every file listed, check its size limit and SHA-256. Paths must be relative and
   inside `rules/`, `signatures/` or `models/`. Models are downloaded from HTTPS URLs
   (GitHub Release assets) listed in the manifest's `models` array.
4. In a staging folder, compile all YARA rules and parse all CSVs. Any error aborts.
5. Swap the staging folder into `<data>/updates` (the previous set is kept until the swap
   succeeds).

Line endings are normalised to LF (see `.gitattributes`) so hashes are identical on every
platform.
