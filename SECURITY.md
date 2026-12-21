# Security policy

OpenAV is security software, so vulnerabilities in it matter more than usual: a scanner
parses untrusted files, and the app can quarantine and delete files.

## Reporting a vulnerability

**Please do not open a public issue.** Report privately through GitHub:
**Security → Report a vulnerability** on this repository
(<https://github.com/raymond2330/openav/security/advisories/new>).

Include the affected version, steps to reproduce, and impact. We aim to acknowledge
reports within 7 days and to publish a fix and advisory as soon as possible after that,
crediting you unless you prefer otherwise.

## In scope

* Crashes, hangs or memory exhaustion triggered by scanning a crafted file
* Path traversal or arbitrary file writes (quarantine restore, signature updates, repair)
* Bypassing SHA-256 verification of signature or model updates
* Ways to make OpenAV quarantine/delete arbitrary files it should not touch
* Code execution through rules, models, settings or the desktop app's web frontend

## Out of scope

* Malware that OpenAV does not detect — please use the *Malware report* issue form instead.
* False positives — use the *False positive* issue form.
* Missing pre-execution blocking (a known limitation, see the README).

## Supported versions

Only the latest release receives security fixes while the project is in 0.x.
