# Scripts

Maintenance scripts. All use the Python 3 standard library only.

| Script | Purpose |
|--------|---------|
| `build_manifest.py` | Regenerates `signatures/manifest.json` (CI runs it on `main`). `--check` fails if it is stale. |
| `validate_signatures.py` | Validates hash signature and allowlist CSV files (CI runs it on pull requests). |
| `make_icon.py` | Draws the 1024px app icon. Regenerate all sizes with `python scripts/make_icon.py icon.png && npx @tauri-apps/cli@^2 icon icon.png -o icons` (then delete `icons/android` and `icons/ios`). |

Model training lives in [`training/`](../training/README.md).
