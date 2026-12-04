"""Optional LLM triage summary layer using Python standard library HTTP only.

This module is strictly a post-detection presentation layer for Markdown reports.
It is disabled by default and never alters detection results, alert counts,
severities, or evaluation metrics.
"""

from __future__ import annotations

import json
import os
import urllib.error
import urllib.request
from typing import Any

from authwatch.models import Alert

DEFAULT_LLM_URL = "https://api.openai.com/v1/chat/completions"
DEFAULT_LLM_MODEL = "gpt-4o-mini"


def resolve_api_key() -> str:
    """Read the LLM API key from ``AUTHWATCH_LLM_API_KEY`` or ``OPENAI_API_KEY``.

    Raises:
        ValueError: If neither environment variable is set.
    """
    key = os.environ.get("AUTHWATCH_LLM_API_KEY") or os.environ.get("OPENAI_API_KEY")
    if not key or not key.strip():
        raise ValueError(
            "Missing API key for --llm-summary: set AUTHWATCH_LLM_API_KEY or OPENAI_API_KEY."
        )
    return key.strip()


def build_alert_payload(alert: Alert) -> dict[str, Any]:
    """Extract only structured alert fields to send to the LLM summary layer."""
    return {
        "id": alert.id,
        "rule_id": alert.rule_id,
        "title": alert.title,
        "severity": alert.severity,
        "mitre_technique": alert.mitre_technique,
        "first_seen": alert.first_seen.isoformat(),
        "last_seen": alert.last_seen.isoformat(),
        "source_ip": alert.source_ip or "(local)",
        "usernames": list(alert.usernames),
        "event_count": alert.event_count,
        "recommended_action": alert.recommended_action,
    }


def summarize_alert(
    alert: Alert,
    api_key: str,
    endpoint_url: str | None = None,
    model: str | None = None,
    timeout_seconds: int = 20,
) -> str:
    """Request a concise 2-sentence plain-English SOC triage note for one alert."""
    url = endpoint_url or os.environ.get("AUTHWATCH_LLM_URL") or DEFAULT_LLM_URL
    chosen_model = model or os.environ.get("AUTHWATCH_LLM_MODEL") or DEFAULT_LLM_MODEL

    structured = build_alert_payload(alert)
    body = {
        "model": chosen_model,
        "temperature": 0.2,
        "max_tokens": 120,
        "messages": [
            {
                "role": "system",
                "content": (
                    "You are a SOC tier-1/tier-2 assistant. Summarize the alert in 1-2 plain-"
                    "English sentences explaining what happened and the first verification step. "
                    "Only state facts present in the JSON."
                ),
            },
            {
                "role": "user",
                "content": json.dumps(structured),
            },
        ],
    }
    req = urllib.request.Request(
        url=url,
        data=json.dumps(body).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "Authorization": f"Bearer {api_key}",
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout_seconds) as resp:
            raw_resp = resp.read().decode("utf-8")
    except urllib.error.URLError as exc:
        return f"LLM summary unavailable ({exc.reason})."

    try:
        parsed = json.loads(raw_resp)
        content = parsed["choices"][0]["message"]["content"]
        return " ".join(str(content).strip().split())
    except (KeyError, IndexError, TypeError, json.JSONDecodeError):
        return "LLM summary unavailable (unexpected response format)."


def generate_triage_notes(alerts: list[Alert]) -> dict[str, str]:
    """Generate plain-English triage notes keyed by ``alert.id``."""
    if not alerts:
        return {}
    api_key = resolve_api_key()
    return {alert.id: summarize_alert(alert, api_key=api_key) for alert in alerts}
