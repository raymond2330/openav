# Machine learning

OpenAV's ML scanner runs [ONNX](https://onnx.ai) models with
[tract](https://github.com/sonos/tract), a pure-Rust inference engine — users don't need
to install any ML runtime.

## Status

No pretrained model is bundled. A model worth shipping needs hundreds of thousands of
labelled samples with licensing that allows redistribution; the project does not have that
yet. Until a model is installed, `openav info` reports `no model installed` and the
other layers protect you.

## Option 1: train your own

### 1. Collect samples — safely

* **Benign:** your own clean software (`C:\Program Files`, `C:\Windows\System32`, `/usr/bin`).
* **Malicious:** public research collections such as [MalwareBazaar](https://bazaar.abuse.ch)
  or [VirusShare](https://virusshare.com) (registration required).
* Handle malware only inside a **virtual machine** without shared folders, keep it in
  password-protected archives when not in use, and add the folder to your antivirus
  exclusions only inside that VM. Never commit samples to git (`samples/` and `malware/`
  are git-ignored).

More data is better: thousands per class at minimum; balanced classes help.

### 2. Extract features

```bash
openav ml extract D:\samples\malware --label malicious --out data.csv
openav ml extract "C:\Program Files"  --label benign    --out data.csv
```

Each run appends rows (`sha256,label,f0…f551`) to the CSV. Only the derived numbers are
stored — the CSV contains no executable content and is safe to share.

### 3. Train

```bash
python -m venv training/.venv
training\.venv\Scripts\activate          # Linux/macOS: source training/.venv/bin/activate
pip install -r training/requirements.txt

openav ml train --data data.csv
```

`openav ml train` runs `training/train.py`, which:

1. de-duplicates samples by hash (and drops hashes labelled both ways),
2. trains a scikit-learn MLP with a stratified 80/20 validation split,
3. picks the decision threshold so the false-positive rate on validation benign files stays
   below `--target-fpr` (default 0.1%),
4. exports the network to ONNX (scaling folded into the first layer) and **verifies** the
   ONNX output matches scikit-learn,
5. writes the manifest next to the model.

Extra options go after `--`, e.g. `openav ml train --data data.csv -- --hidden 256 128`.
The model is saved to your personal models folder and used on the next scan:

```bash
openav ml info
openav ml predict suspicious.exe
```

ML alone produces a **suspicious** (medium) detection; when heuristics independently agree
the file becomes **malicious**. This limits the damage a weak model can do.

## Option 2: use a pretrained model

Any ONNX model that outputs a malicious probability works if you describe its input in a
manifest. Put `name.onnx` and `name.json` in `<data dir>/user/models/`:

```json
{
  "name": "my-model",
  "version": "1",
  "description": "where it came from, what it was trained on",
  "input": { "kind": "raw_bytes", "length": 1048576, "dtype": "i32", "pad_value": 256 },
  "threshold": 0.9,
  "file_kinds": ["pe"]
}
```

| Field | Meaning |
|-------|---------|
| `input.kind` | `features_v1` (OpenAV's 552 features, `feature_count: 552`) or `raw_bytes` |
| `length`, `dtype`, `pad_value` | `raw_bytes` only: first `length` bytes as `f32`/`i32`/`i64`, padded with `pad_value` (MalConv-style models often use 256) |
| `threshold` | Probability at or above which a file is flagged |
| `file_kinds` | `pe`, `elf`, `macho`, `script`, `office`, `pdf`, `archive`, `text`, `unknown`, or `any` |

The model must take a single input of shape `[1, N]` and produce `[1, 1]` (probability or
logit) or `[1, 2]` (class probabilities, index 1 = malicious).

Check the model's license before redistributing it.

## Option 3: community models

Maintainers can publish a model as a GitHub Release asset and list it in
`signatures/models.json`:

```json
[{ "path": "models/openav-ml.onnx", "url": "https://github.com/raymond2330/openav/releases/download/models-v1/openav-ml.onnx", "sha256": "…" }]
```

Commit the matching `models/openav-ml.json` manifest. `openav update` downloads and
verifies the model.

## Feature set (`openav-features-v1`)

| Range | Count | Content |
|-------|-------|---------|
| byte histogram | 256 | Normalised byte frequencies |
| byte-entropy histogram | 256 | Joint distribution of (window entropy, byte nibble), EMBER-style |
| general | 16 | Size, entropy, printable strings, file kind flags… |
| PE | 24 | Sections, entropy, imports, injection/anti-debug API counts, signature, overlay… |

`openav ml extract` writes column names in the CSV header. If the feature set changes in a
future version, its name changes too and older models are rejected with a clear message
instead of producing wrong predictions.
