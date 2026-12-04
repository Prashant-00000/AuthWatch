"""Evaluation of generated alerts against synthetic ground-truth labels."""

from __future__ import annotations

import json
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any


@dataclass(slots=True)
class RuleMetrics:
    """Precision/recall counts for a single rule."""

    rule_id: str
    tp: int = 0
    fp: int = 0
    fn: int = 0

    @property
    def precision(self) -> float | None:
        """Return precision in [0, 1], or None when ``tp + fp == 0``."""
        denom = self.tp + self.fp
        return self.tp / denom if denom > 0 else None

    @property
    def recall(self) -> float | None:
        """Return recall in [0, 1], or None when ``tp + fn == 0``."""
        denom = self.tp + self.fn
        return self.tp / denom if denom > 0 else None


@dataclass(slots=True)
class EvaluationReport:
    """Complete evaluation summary comparing emitted alerts against labels."""

    target_format: str | None
    total_alerts: int
    total_labels: int
    per_rule: dict[str, RuleMetrics] = field(default_factory=dict)
    false_positives: list[dict[str, Any]] = field(default_factory=list)
    false_negatives: list[dict[str, Any]] = field(default_factory=list)

    @property
    def overall_precision(self) -> float | None:
        """Micro-averaged precision across all evaluated rules."""
        tp = sum(m.tp for m in self.per_rule.values())
        fp = sum(m.fp for m in self.per_rule.values())
        return tp / (tp + fp) if (tp + fp) > 0 else None

    @property
    def overall_recall(self) -> float | None:
        """Micro-averaged recall across all evaluated rules."""
        tp = sum(m.tp for m in self.per_rule.values())
        fn = sum(m.fn for m in self.per_rule.values())
        return tp / (tp + fn) if (tp + fn) > 0 else None


def _matches(alert: dict[str, Any], label: dict[str, Any], tolerance_seconds: int = 5) -> bool:
    """Return True if an alert matches a label on rule, IP, and overlapping window."""
    if alert.get("rule_id") != label.get("expected_rule"):
        return False
    if alert.get("source_ip", "") != label.get("source_ip", ""):
        return False

    a_start = datetime.fromisoformat(alert["first_seen"])
    a_end = datetime.fromisoformat(alert["last_seen"])
    l_start = datetime.fromisoformat(label["start_time"])
    l_end = datetime.fromisoformat(label["end_time"])
    tol = timedelta(seconds=tolerance_seconds)
    return a_start <= (l_end + tol) and a_end >= (l_start - tol)


def evaluate_alerts(
    alerts: list[dict[str, Any]],
    labels: list[dict[str, Any]],
    target_format: str | None = None,
) -> EvaluationReport:
    """Compare emitted alert dictionaries against ground-truth scenario labels.

    Args:
        alerts: Alert dictionaries loaded from ``alerts.json``.
        labels: Ground-truth scenario dictionaries from ``labels.json``.
        target_format: Optional format filter (``"linux"`` or ``"windows"``). If
            provided, only labels matching that format are evaluated.

    Returns:
        ``EvaluationReport`` with per-rule TP/FP/FN, precision, recall, and
        explicit false-positive / false-negative lists.
    """
    scoped_labels = (
        [lbl for lbl in labels if lbl.get("format") == target_format]
        if target_format
        else list(labels)
    )

    metrics: dict[str, RuleMetrics] = defaultdict(lambda: RuleMetrics(rule_id=""))
    matched_alert_indices: set[int] = set()
    false_negatives: list[dict[str, Any]] = []

    for label in scoped_labels:
        rule_id = str(label["expected_rule"])
        if rule_id not in metrics:
            metrics[rule_id] = RuleMetrics(rule_id=rule_id)

        matched_idx: int | None = None
        for idx, alert in enumerate(alerts):
            if idx in matched_alert_indices:
                continue
            if _matches(alert, label):
                matched_idx = idx
                break

        if matched_idx is not None:
            matched_alert_indices.add(matched_idx)
            metrics[rule_id].tp += 1
        else:
            metrics[rule_id].fn += 1
            false_negatives.append(label)

    false_positives: list[dict[str, Any]] = []
    for idx, alert in enumerate(alerts):
        if idx in matched_alert_indices:
            continue
        rule_id = str(alert.get("rule_id", "UNKNOWN"))
        if rule_id not in metrics:
            metrics[rule_id] = RuleMetrics(rule_id=rule_id)
        metrics[rule_id].fp += 1
        false_positives.append(alert)

    ordered_metrics = {rid: metrics[rid] for rid in sorted(metrics.keys())}
    return EvaluationReport(
        target_format=target_format,
        total_alerts=len(alerts),
        total_labels=len(scoped_labels),
        per_rule=ordered_metrics,
        false_positives=false_positives,
        false_negatives=false_negatives,
    )


def evaluate_files(alerts_path: Path | str, labels_path: Path | str) -> EvaluationReport:
    """Load ``alerts.json`` and ``labels.json`` from disk and compute evaluation metrics."""
    a_path = Path(alerts_path)
    l_path = Path(labels_path)
    if not a_path.is_file():
        raise FileNotFoundError(f"Alerts file not found: {a_path}")
    if not l_path.is_file():
        raise FileNotFoundError(f"Labels file not found: {l_path}")

    raw_alerts = json.loads(a_path.read_text(encoding="utf-8"))
    if isinstance(raw_alerts, dict):
        alerts = list(raw_alerts.get("alerts", []))
        target_format = raw_alerts.get("format")
    elif isinstance(raw_alerts, list):
        alerts = raw_alerts
        target_format = None
    else:
        raise ValueError("alerts.json must be a JSON object with an 'alerts' key or a JSON list")

    raw_labels = json.loads(l_path.read_text(encoding="utf-8"))
    if isinstance(raw_labels, dict):
        labels = list(raw_labels.get("scenarios", []))
    elif isinstance(raw_labels, list):
        labels = raw_labels
    else:
        raise ValueError("labels.json must be a JSON object with a 'scenarios' key or a JSON list")

    return evaluate_alerts(alerts=alerts, labels=labels, target_format=target_format)


def _fmt_ratio(value: float | None) -> str:
    """Format a precision/recall ratio as a percentage string or 'N/A'."""
    return f"{value * 100:.1f}%" if value is not None else "N/A"


def format_evaluation_report(report: EvaluationReport) -> str:
    """Render an ``EvaluationReport`` into a readable console table."""
    scope = report.target_format if report.target_format else "all"
    lines = [
        f"Evaluation Summary (format={scope}, alerts={report.total_alerts}, labels={report.total_labels})",  # noqa: E501
        f"{'Rule':<8} {'TP':>4} {'FP':>4} {'FN':>4} {'Precision':>10} {'Recall':>10}",
        "-" * 46,
    ]
    for rid, m in report.per_rule.items():
        lines.append(
            f"{rid:<8} {m.tp:>4} {m.fp:>4} {m.fn:>4} "
            f"{_fmt_ratio(m.precision):>10} {_fmt_ratio(m.recall):>10}"
        )
    lines.extend(
        [
            "-" * 46,
            (
                f"{'OVERALL':<8} "
                f"{sum(m.tp for m in report.per_rule.values()):>4} "
                f"{sum(m.fp for m in report.per_rule.values()):>4} "
                f"{sum(m.fn for m in report.per_rule.values()):>4} "
                f"{_fmt_ratio(report.overall_precision):>10} "
                f"{_fmt_ratio(report.overall_recall):>10}"
            ),
            "",
        ]
    )

    if report.false_positives:
        lines.append("False Positives:")
        for fp in report.false_positives:
            lines.append(
                f"  - {fp.get('id', '?')} {fp.get('rule_id')} "
                f"ip={fp.get('source_ip', '') or '(local)'} "
                f"({fp.get('first_seen')} .. {fp.get('last_seen')})"
            )
    else:
        lines.append("False Positives: None")

    if report.false_negatives:
        lines.append("False Negatives:")
        for fn in report.false_negatives:
            lines.append(
                f"  - {fn.get('id', '?')} {fn.get('expected_rule')} "
                f"({fn.get('scenario_type')}) ip={fn.get('source_ip', '') or '(local)'}"
            )
    else:
        lines.append("False Negatives: None")

    return "\n".join(lines)
