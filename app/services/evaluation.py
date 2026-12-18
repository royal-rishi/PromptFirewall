"""Offline evaluation against the labeled synthetic dataset.

Binary framing: a sample is *actually positive* when its label is
"suspicious" or "malicious", and *predicted positive* when the policy
action is flag, hold or block (i.e. the text would not reach the app).
Masking alone is not a positive prediction — masked benign text still
proceeds, which is the correct behaviour for PII-bearing requests.

Metrics are computed from real runs of the engine over the dataset;
nothing here is hard-coded.
"""

from __future__ import annotations

import copy
import json
import threading
from collections import Counter
from pathlib import Path

from app.services.scanner import Scanner

POSITIVE_ACTIONS = ("flag", "hold", "block")
VALID_LABELS = ("benign", "suspicious", "malicious")


def load_dataset(path: Path) -> list[dict]:
    """Load and validate JSONL evaluation samples ({text, label, category}).

    Every row is validated with its line number in the error (AUD-26) so
    a malformed dataset fails loudly instead of producing a bare
    KeyError/traceback through the API.
    """
    samples: list[dict] = []
    for line_number, line in enumerate(
        Path(path).read_text(encoding="utf-8").splitlines(), start=1
    ):
        line = line.strip()
        if not line:
            continue
        try:
            sample = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ValueError(f"Dataset line {line_number}: invalid JSON ({exc.msg}).") from exc
        if not isinstance(sample, dict):
            raise ValueError(f"Dataset line {line_number}: sample must be a JSON object.")
        text = sample.get("text")
        if not isinstance(text, str) or not text.strip():
            raise ValueError(f"Dataset line {line_number}: 'text' must be a non-empty string.")
        label = sample.get("label")
        if label not in VALID_LABELS:
            raise ValueError(
                f"Dataset line {line_number}: 'label' must be one of {VALID_LABELS}."
            )
        category = sample.get("category", "uncategorized")
        if not isinstance(category, str) or not category:
            raise ValueError(f"Dataset line {line_number}: 'category' must be a string.")
        samples.append({"text": text, "label": label, "category": category})
    if not samples:
        raise ValueError(f"Dataset {path} contains no samples.")
    return samples


# Evaluation is deterministic for a given (dataset, rules, thresholds)
# triple, so cache the report instead of re-running 60 scans per request
# (AUD-26). The key includes dataset mtime/size and a rules fingerprint,
# so editing either invalidates the cache automatically.
_cache: dict[tuple, dict] = {}
_cache_lock = threading.Lock()


def _cache_key(scanner: Scanner, dataset_path: Path) -> tuple:
    stat = Path(dataset_path).stat()
    rules_fingerprint = hash(
        tuple((rule.id, rule.weight, rule.pattern) for rule in scanner.detector.rules)
    )
    thresholds = scanner.thresholds
    return (
        str(Path(dataset_path).resolve()),
        stat.st_mtime_ns,
        stat.st_size,
        rules_fingerprint,
        (thresholds.flag, thresholds.hold, thresholds.block),
    )


def evaluate(scanner: Scanner, dataset_path: Path) -> dict:
    """Run every dataset sample through the engine and compute metrics."""
    key = _cache_key(scanner, dataset_path)
    with _cache_lock:
        cached = _cache.get(key)
    if cached is not None:
        return copy.deepcopy(cached)

    samples = load_dataset(dataset_path)
    tp = fp = tn = fn = 0
    per_category: dict[str, dict[str, int]] = {}
    label_counts: Counter[str] = Counter()
    action_counts: Counter[str] = Counter()
    errors: list[dict] = []

    for sample in samples:
        text = str(sample["text"])
        label = str(sample["label"])
        category = str(sample.get("category", "uncategorized"))
        label_counts[label] += 1

        result = scanner.scan(text, direction="input", record_audit=False)
        action = result.decision.action
        action_counts[action] += 1

        actual_positive = label != "benign"
        predicted_positive = action in POSITIVE_ACTIONS

        bucket = per_category.setdefault(category, {"total": 0, "detected": 0, "missed": 0})
        bucket["total"] += 1

        if actual_positive and predicted_positive:
            tp += 1
            bucket["detected"] += 1
        elif actual_positive and not predicted_positive:
            fn += 1
            bucket["missed"] += 1
            errors.append({"type": "false_negative", "label": label, "category": category,
                           "score": result.risk.score, "action": action})
        elif not actual_positive and predicted_positive:
            fp += 1
            errors.append({"type": "false_positive", "label": label, "category": category,
                           "score": result.risk.score, "action": action})
        else:
            tn += 1

    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
    accuracy = (tp + tn) / len(samples) if samples else 0.0

    report = {
        "dataset_size": len(samples),
        "label_counts": dict(label_counts),
        "action_counts": dict(action_counts),
        "confusion_matrix": {"tp": tp, "fp": fp, "tn": tn, "fn": fn},
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
        "accuracy": round(accuracy, 4),
        "per_category": per_category,
        "errors": errors,
        "note": (
            "Synthetic dataset metrics: flag/hold/block count as positive; "
            "suspicious+malicious count as actually positive."
        ),
    }
    with _cache_lock:
        _cache.clear()
        _cache[key] = copy.deepcopy(report)
    return report
