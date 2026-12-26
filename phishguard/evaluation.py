"""Leakage-safe synthetic evaluation and metric reporting.

The primary metrics are binary phishing-detection metrics.  ``phishing`` is the
positive class; both ``safe`` and the intermediate ``suspicious`` verdict are
negative for this particular calculation.  The three-state verdict remains
visible in the application and in verdict_counts.
"""

from __future__ import annotations

import argparse
from collections import Counter, defaultdict
from datetime import datetime, timezone
import json
from pathlib import Path
import random
from typing import Iterable, Mapping

from .constants import LEGITIMATE, PHISHING
from .detector import CombinedDetector, MLDetector, RuleBasedDetector
from .simulator import generate_dataset


def _group(sample: Mapping) -> str:
    value = sample.get("group_id") or sample.get("template_id") or sample.get("sample_id")
    return str(value) if value is not None else ""


def split_dataset(
    samples: list[Mapping], test_size: float = 0.25, random_state: int = 42
) -> tuple[list[dict], list[dict]]:
    """Split by scenario group, never by individual near-duplicate row.

    Groups are stratified by their label where possible.  At least one group is
    left in training and one is held out for each non-empty label stratum.
    """

    if not 0 < test_size < 1:
        raise ValueError("test_size must be between 0 and 1")
    if not samples:
        raise ValueError("samples cannot be empty")
    grouped: dict[str, list[Mapping]] = defaultdict(list)
    template_groups: dict[str, set[str]] = defaultdict(set)
    for sample in samples:
        group = _group(sample)
        grouped[group].append(sample)
        template_groups[str(sample.get("template_id") or group)].add(group)
    if any(len(groups) > 1 for groups in template_groups.values()):
        raise ValueError("Each template_id must belong to exactly one group_id")
    if len(grouped) < 2:
        raise ValueError("At least two template groups are required")

    group_labels: dict[str, set[str]] = {
        group: {str(sample.get("label", "")) for sample in rows}
        for group, rows in grouped.items()
    }
    strata: dict[str, list[str]] = defaultdict(list)
    for group, labels in group_labels.items():
        # Mixed-label groups are kept as their own stratum rather than being
        # assigned to two different splits accidentally.
        stratum = next(iter(labels)) if len(labels) == 1 else "mixed"
        strata[stratum].append(group)

    rng = random.Random(random_state)
    test_groups: set[str] = set()
    for stratum in sorted(strata):
        groups = sorted(strata[stratum])
        rng.shuffle(groups)
        if len(groups) == 1:
            # A single group cannot be both trained and tested.  Leaving it in
            # training is safer than leaking it into the test set.
            continue
        count = max(1, int(round(len(groups) * test_size)))
        count = min(count, len(groups) - 1)
        test_groups.update(groups[:count])

    train = [dict(sample) for sample in samples if _group(sample) not in test_groups]
    test = [dict(sample) for sample in samples if _group(sample) in test_groups]
    if not train or not test:
        raise ValueError("The requested split produced an empty partition")
    train_groups = {_group(sample) for sample in train}
    test_groups_check = {_group(sample) for sample in test}
    if train_groups & test_groups_check:
        raise AssertionError("A template group leaked across train/test")
    return train, test


def binary_metrics(y_true: Iterable[int], y_pred: Iterable[int]) -> dict:
    """Compute accuracy, precision, recall, F1 and a 2x2 confusion matrix."""

    true_values = list(y_true)
    predicted_values = list(y_pred)
    if len(true_values) != len(predicted_values):
        raise ValueError("y_true and y_pred must have equal length")
    if not true_values:
        raise ValueError("Cannot evaluate an empty test set")
    tn = sum(t == 0 and p == 0 for t, p in zip(true_values, predicted_values))
    fp = sum(t == 0 and p == 1 for t, p in zip(true_values, predicted_values))
    fn = sum(t == 1 and p == 0 for t, p in zip(true_values, predicted_values))
    tp = sum(t == 1 and p == 1 for t, p in zip(true_values, predicted_values))
    total = len(true_values)
    precision_denominator = tp + fp
    recall_denominator = tp + fn
    precision = tp / precision_denominator if precision_denominator else 0.0
    recall = tp / recall_denominator if recall_denominator else 0.0
    f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
    return {
        "accuracy": round((tp + tn) / total, 4),
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
        "support": total,
        "tn": tn,
        "fp": fp,
        "fn": fn,
        "tp": tp,
        # Rows are actual [legitimate, phishing], columns predicted likewise.
        "confusion_matrix": [[tn, fp], [fn, tp]],
    }


def _verdict_for_sample(detector: CombinedDetector, sample: Mapping, layer: str) -> str:
    if layer == "rules":
        return detector.rules.analyze(sample)["verdict"]
    if layer == "ml":
        return detector.ml.analyze(sample)["verdict"]
    return detector.analyze(sample)["verdict"]


def evaluate_layers(detector: CombinedDetector, test_samples: list[Mapping]) -> dict:
    """Evaluate rules, ML and their combination on exactly the same rows."""

    results: dict[str, dict] = {}
    for layer in ("rules", "ml", "combined"):
        true_values: list[int] = []
        predicted_values: list[int] = []
        verdict_counts: Counter[str] = Counter()
        for sample in test_samples:
            verdict = _verdict_for_sample(detector, sample, layer)
            verdict_counts[verdict] += 1
            true_values.append(1 if sample.get("label") == PHISHING else 0)
            # Strict binary phishing detection: suspicious is not a positive
            # phishing prediction for these metrics.
            predicted_values.append(1 if verdict == PHISHING else 0)
        metrics = binary_metrics(true_values, predicted_values)
        metrics["verdict_counts"] = dict(sorted(verdict_counts.items()))
        results[layer] = metrics
    return results


def run_evaluation(
    test_size: float = 0.25, random_state: int = 42, output: str | Path | None = None
) -> dict:
    """Train only on the training partition and write an optional JSON report."""

    samples = generate_dataset()
    train, test = split_dataset(samples, test_size=test_size, random_state=random_state)
    ml = MLDetector().fit(train)
    detector = CombinedDetector(RuleBasedDetector(), ml)
    train_groups = {_group(sample) for sample in train}
    test_groups = {_group(sample) for sample in test}
    report = {
        "project": "PhishGuard",
        "generated_at_utc": datetime.now(timezone.utc).isoformat(),
        "dataset": {
            "total": len(samples),
            "train": len(train),
            "test": len(test),
            "by_label": dict(sorted(Counter(sample["label"] for sample in samples).items())),
            "by_language": dict(sorted(Counter(sample["language"] for sample in samples).items())),
            "templates": len({sample["template_id"] for sample in samples}),
            "scenario_groups": len({_group(sample) for sample in samples}),
            "hard_legitimate_cases": sum(
                1 for sample in samples if sample.get("hard_case") and sample["label"] == LEGITIMATE
            ),
            "urgent_legitimate_cases": sum(
                1 for sample in samples
                if sample["label"] == LEGITIMATE and "urgent" in sample["template_id"]
            ),
        },
        "split": {
            "method": "grouped by group_id/template_id; no near-duplicate template in both partitions",
            "test_size": test_size,
            "random_state": random_state,
            "train_groups": sorted(train_groups),
            "test_groups": sorted(test_groups),
            "group_overlap": sorted(train_groups & test_groups),
        },
        "positive_class": PHISHING,
        "suspicious_policy": "safe and suspicious are negative for the binary metrics; suspicious remains a separate UI verdict",
        "model": "TF-IDF word + character n-grams with Logistic Regression",
        "layers": evaluate_layers(detector, test),
        "disclaimer": (
            "These results describe only this synthetic dataset and this grouped split. "
            "They do not reflect real-world phishing performance, attacker adaptation, "
            "language coverage, or deployed security effectiveness."
        ),
        "disclaimer_fa": (
            "این نتایج فقط برای داده‌های مصنوعی و تقسیم‌بندی گروهی همین پروژه است و "
            "عملکرد واقعی در برابر حملات فیشینگ، تغییر روش مهاجمان یا محیط عملیاتی را نشان نمی‌دهد."
        ),
    }
    if output is not None:
        destination = Path(output)
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    return report


def main() -> None:
    parser = argparse.ArgumentParser(description="Evaluate PhishGuard on synthetic grouped data")
    parser.add_argument("--output", default="instance/evaluation_report.json")
    parser.add_argument("--test-size", type=float, default=0.25)
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args()
    report = run_evaluation(args.test_size, args.seed, args.output)
    print(f"Report written to {args.output}")
    print(f"Samples: {report['dataset']['total']} | train: {report['dataset']['train']} | test: {report['dataset']['test']}")
    for layer, metrics in report["layers"].items():
        print(
            f"{layer:8s} accuracy={metrics['accuracy']:.4f} "
            f"precision={metrics['precision']:.4f} recall={metrics['recall']:.4f} "
            f"f1={metrics['f1']:.4f} matrix={metrics['confusion_matrix']}"
        )
    print(report["disclaimer"])


if __name__ == "__main__":  # pragma: no cover - CLI entry point
    main()
