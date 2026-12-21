#!/usr/bin/env python3
"""Trains an OpenAV malware classifier and exports it as ONNX.

Input:  CSV files produced by `openav ml extract` (columns: sha256, label, f0..fN).
Output: <out>.onnx and <out>.json (the manifest OpenAV reads).

The model is a small multilayer perceptron (scikit-learn). Feature scaling is folded
into the first layer, so the ONNX graph takes raw feature vectors exactly as OpenAV's
Rust code produces them. The ONNX graph is built by hand from the trained weights
(MatMul/Add/Relu/Sigmoid, opset 13), which tract — OpenAV's inference engine —
supports fully. After export the ONNX model is evaluated with onnx's reference
runtime and compared against scikit-learn to verify the export.

Usage:
    python training/train.py --data malicious.csv benign.csv --out my-model.onnx
    python training/train.py --data *.csv --out m.onnx --hidden 256 128 --target-fpr 0.001

See docs/ml-training.md for collecting data safely.
"""

import argparse
import csv
import json
import sys
from pathlib import Path

try:
    import numpy as np
    import onnx
    from onnx import TensorProto, helper, numpy_helper
    from onnx.reference import ReferenceEvaluator
    from sklearn.metrics import roc_auc_score
    from sklearn.model_selection import train_test_split
    from sklearn.neural_network import MLPClassifier
    from sklearn.preprocessing import StandardScaler
except ImportError as error:  # pragma: no cover - guidance for users
    sys.exit(f"missing dependency ({error.name}); run: pip install -r training/requirements.txt")

FEATURE_VERSION = "openav-features-v1"


def load_dataset(paths):
    """Reads feature CSVs; duplicate files (same SHA-256) are kept once."""
    seen = {}
    feature_count = None
    for path in paths:
        with open(path, newline="", encoding="utf-8") as handle:
            reader = csv.reader(handle)
            header = next(reader, None)
            if not header or header[:2] != ["sha256", "label"]:
                sys.exit(f"{path}: not a file produced by `openav ml extract`")
            count = len(header) - 2
            if feature_count is None:
                feature_count = count
            elif count != feature_count:
                sys.exit(f"{path}: has {count} features, expected {feature_count}")
            for row in reader:
                if len(row) != count + 2:
                    continue
                sha256, label = row[0], int(row[1])
                if sha256 in seen and seen[sha256][0] is None:
                    continue  # already dropped as conflicting
                if sha256 in seen and seen[sha256][0] != label:
                    print(f"warning: {sha256} is labelled both benign and malicious; dropping it")
                    seen[sha256] = (None, None)
                    continue
                seen[sha256] = (label, row[2:])
    rows = [(label, values) for label, values in seen.values() if label is not None]
    if not rows:
        sys.exit("no training rows found")
    labels = np.array([label for label, _ in rows], dtype=np.int64)
    features = np.array([values for _, values in rows], dtype=np.float32)
    return features, labels, feature_count


def fold_scaler(model, scaler):
    """Returns layer weights with (x - mean) / scale folded into the first layer."""
    weights = [w.astype(np.float32) for w in model.coefs_]
    biases = [b.astype(np.float32) for b in model.intercepts_]
    scale = scaler.scale_.astype(np.float32)
    mean = scaler.mean_.astype(np.float32)
    first = weights[0] / scale[:, None]
    biases[0] = biases[0] - (mean / scale) @ weights[0]
    weights[0] = first
    return weights, biases


def export_onnx(weights, biases, feature_count, path):
    """Builds input[1,N] -> (MatMul, Add, Relu)* -> MatMul, Add -> Sigmoid -> probability[1,1]."""
    nodes, initializers = [], []
    current = "features"
    for index, (weight, bias) in enumerate(zip(weights, biases)):
        w_name, b_name = f"W{index}", f"B{index}"
        initializers.append(numpy_helper.from_array(weight, w_name))
        initializers.append(numpy_helper.from_array(bias, b_name))
        nodes.append(helper.make_node("MatMul", [current, w_name], [f"mm{index}"]))
        nodes.append(helper.make_node("Add", [f"mm{index}", b_name], [f"z{index}"]))
        if index < len(weights) - 1:
            nodes.append(helper.make_node("Relu", [f"z{index}"], [f"h{index}"]))
            current = f"h{index}"
        else:
            nodes.append(helper.make_node("Sigmoid", [f"z{index}"], ["probability"]))
    graph = helper.make_graph(
        nodes,
        "openav_mlp",
        [helper.make_tensor_value_info("features", TensorProto.FLOAT, [1, feature_count])],
        [helper.make_tensor_value_info("probability", TensorProto.FLOAT, [1, 1])],
        initializers,
    )
    model = helper.make_model(graph, opset_imports=[helper.make_opsetid("", 13)], producer_name="openav-train")
    model.ir_version = 8  # widely supported by ONNX runtimes, including tract
    onnx.checker.check_model(model)
    onnx.save(model, str(path))
    return model


def verify_export(model_proto, sklearn_model, scaler, samples):
    """Checks that the ONNX graph reproduces scikit-learn's probabilities."""
    evaluator = ReferenceEvaluator(model_proto)
    expected = sklearn_model.predict_proba(scaler.transform(samples))[:, 1]
    worst = 0.0
    for row, want in zip(samples, expected):
        got = evaluator.run(None, {"features": row.reshape(1, -1).astype(np.float32)})[0][0, 0]
        worst = max(worst, abs(float(got) - float(want)))
    if worst > 1e-3:
        sys.exit(f"ONNX export verification failed: max difference {worst:.6f}")
    print(f"ONNX export verified on {len(samples)} samples (max difference {worst:.2e})")


def choose_threshold(probabilities, labels, target_fpr):
    """Smallest threshold whose false-positive rate on benign validation files is <= target."""
    benign = np.sort(probabilities[labels == 0])
    if len(benign) == 0:
        return 0.9
    index = min(len(benign) - 1, int(np.ceil((1.0 - target_fpr) * len(benign))) - 1)
    return float(min(0.999, max(0.5, benign[max(index, 0)] + 1e-6)))


def main():
    parser = argparse.ArgumentParser(description="Train an OpenAV ONNX malware classifier")
    parser.add_argument("--data", nargs="+", required=True, help="CSV files from `openav ml extract`")
    parser.add_argument("--out", required=True, help="output .onnx path (a .json manifest is written next to it)")
    parser.add_argument("--hidden", nargs="+", type=int, default=[128, 64], help="hidden layer sizes")
    parser.add_argument("--target-fpr", type=float, default=0.001, help="false-positive rate used to pick the threshold")
    parser.add_argument("--file-kinds", nargs="+", default=["pe"], help="file kinds the model applies to (pe, elf, script, any)")
    parser.add_argument("--name", default="openav-ml-custom")
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args()

    features, labels, feature_count = load_dataset(args.data)
    malicious, benign = int(labels.sum()), int((labels == 0).sum())
    print(f"{len(labels)} unique samples: {malicious} malicious, {benign} benign, {feature_count} features")
    if malicious < 50 or benign < 50:
        sys.exit("need at least 50 malicious and 50 benign samples (thousands are recommended)")

    x_train, x_test, y_train, y_test = train_test_split(
        features, labels, test_size=0.2, stratify=labels, random_state=args.seed
    )
    scaler = StandardScaler().fit(x_train)
    model = MLPClassifier(
        hidden_layer_sizes=tuple(args.hidden),
        activation="relu",
        alpha=1e-4,
        early_stopping=True,
        max_iter=300,
        random_state=args.seed,
    )
    model.fit(scaler.transform(x_train), y_train)

    probabilities = model.predict_proba(scaler.transform(x_test))[:, 1]
    threshold = choose_threshold(probabilities, y_test, args.target_fpr)
    predicted = probabilities >= threshold
    tpr = float(predicted[y_test == 1].mean())
    fpr = float(predicted[y_test == 0].mean())
    auc = roc_auc_score(y_test, probabilities)
    print(f"validation: ROC AUC {auc:.4f}, threshold {threshold:.4f}, detection rate {tpr:.2%}, false positives {fpr:.3%}")

    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    weights, biases = fold_scaler(model, scaler)
    proto = export_onnx(weights, biases, feature_count, out)
    verify_export(proto, model, scaler, x_test[: min(200, len(x_test))])

    manifest = {
        "name": args.name,
        "version": "1",
        "description": (
            f"MLP {args.hidden} trained on {malicious} malicious / {benign} benign samples; "
            f"validation AUC {auc:.4f}, detection {tpr:.2%} at {fpr:.3%} false positives"
        ),
        "input": {"kind": "features_v1", "feature_count": feature_count, "feature_version": FEATURE_VERSION},
        "threshold": round(threshold, 6),
        "file_kinds": args.file_kinds,
    }
    out.with_suffix(".json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    print(f"saved {out} and {out.with_suffix('.json')}")


if __name__ == "__main__":
    main()
