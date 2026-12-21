# YARA rules

OpenAV compiles every `*.yar` / `*.yara` file in this folder (recursively) with
[YARA-X](https://github.com/VirusTotal/yara-x). Each file gets its own namespace, so
rule names only need to be unique within a file. A file that fails to compile is
skipped and reported; it never prevents the other rules from loading.

| Path | Contents |
|------|----------|
| `default.yar` | Built-in rules maintained by the core team |
| `community/` | Rules contributed by the community through pull requests |

Personal rules that you do not want to share go in your data folder instead
(`openav rules add my-rule.yar`); they are loaded in addition to these.

## Metadata

```yara
rule Family_Variant
{
    meta:
        threat_name = "Trojan.Win32.Family"   // shown to the user
        severity    = "high"                  // low | medium | high | critical
        description = "What it detects and why"
        author      = "your GitHub handle"
        reference   = "https://link-to-analysis"
        sample      = "sha256 of a sample (never upload the sample itself)"
    strings:
        ...
    condition:
        ...
}
```

* **high / critical** — the file is reported as *malicious* and quarantined by default.
  Use only when the rule is specific to the malware family.
* **low / medium** — the file is reported as *suspicious* and only reported by default.

## Contribution checklist

1. The rule matches the sample(s) you reference (`openav scan sample --action report`).
2. The rule does **not** match clean software: scan at least your `C:\Windows\System32`
   (or `/usr/bin`) and `Program Files` folders with your rule and report the result in
   the pull request.
3. `openav rules validate rules/` passes (CI checks this too).
4. Prefer several specific strings combined with a file-type check (`uint16(0) == 0x5A4D`)
   over a single short string. Avoid patterns shorter than 4 bytes.
5. Do not paste long verbatim strings that other antivirus products detect (for example
   the EICAR string) — use hex or split strings so the rule file itself is not flagged.
