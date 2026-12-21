# Models

OpenAV looks for an ONNX model here (bundled models) and in your personal models folder
(`<data dir>/user/models`, used first). A model is two files:

* `name.onnx` — the model
* `name.json` — its manifest (input format, threshold, file kinds); format documented
  in [`docs/ml-training.md`](../docs/ml-training.md)

**No model is bundled yet.** Shipping a useful pretrained model requires a large,
legally redistributable training set, which the project does not have at the moment.
Until one is published, the ML layer is inactive and OpenAV relies on signatures,
heuristics and behavior monitoring. Options:

1. **Train your own** with `openav ml extract` + `openav ml train` (see the guide).
2. **Bring a pretrained model** that takes either OpenAV's feature vector
   (`features_v1`) or raw file bytes (`raw_bytes`, e.g. MalConv-style networks) and
   outputs a malicious probability. Write a manifest for it and drop both files in your
   personal models folder.
3. **Community models** are published as GitHub Release assets and listed in
   `signatures/models.json`, so `openav update` downloads and verifies them.

Model binaries (`*.onnx`) are git-ignored; never commit them to the repository.
