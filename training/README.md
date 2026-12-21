# Training your own model

Short version (full guide: [`docs/ml-training.md`](../docs/ml-training.md)):

```bash
python -m venv training/.venv
# Windows: training\.venv\Scripts\activate    Linux/macOS: source training/.venv/bin/activate
pip install -r training/requirements.txt

openav ml extract /path/to/malware-samples --label malicious --out data.csv
openav ml extract "C:\Program Files" --label benign --out data.csv
openav ml train --data data.csv
openav ml info
```

`openav ml train` runs `train.py` and saves the model to your personal models folder,
where OpenAV picks it up automatically. You can also run `train.py` directly; see
`python training/train.py --help`.
