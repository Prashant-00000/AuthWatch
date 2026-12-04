"""Tests for the optional --llm-summary triage summary layer."""

from __future__ import annotations

import json
from io import BytesIO
from pathlib import Path
from unittest.mock import patch

import pytest

from authwatch.cli import main
from authwatch.llm_summary import resolve_api_key


class _FakeHTTPResponse:
    """Minimal context-manager mock for urllib.request.urlopen."""

    def __init__(self, payload: dict[str, object]) -> None:
        self._buf = BytesIO(json.dumps(payload).encode("utf-8"))

    def read(self) -> bytes:
        return self._buf.read()

    def __enter__(self) -> _FakeHTTPResponse:
        return self

    def __exit__(self, *args: object) -> None:
        return None


def test_resolve_api_key_requires_env_var(monkeypatch: pytest.MonkeyPatch) -> None:
    """resolve_api_key fails cleanly when no API key env var is set."""
    monkeypatch.delenv("AUTHWATCH_LLM_API_KEY", raising=False)
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    with pytest.raises(ValueError, match="AUTHWATCH_LLM_API_KEY"):
        resolve_api_key()

    monkeypatch.setenv("AUTHWATCH_LLM_API_KEY", "test-placeholder-token")
    assert resolve_api_key() == "test-placeholder-token"


def test_cli_llm_summary_adds_triage_note_without_changing_alerts(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """--llm-summary adds Markdown triage notes while leaving alerts.json unchanged."""
    log_file = tmp_path / "auth.log"
    lines = [
        (
            f"Mar 10 10:00:{i:02d} bastion01 sshd[10]: "
            f"Failed password for admin from 203.0.113.10 port 4000{i} ssh2"
        )
        for i in range(5)
    ]
    log_file.write_text("\n".join(lines) + "\n", encoding="utf-8")

    out_plain = tmp_path / "plain"
    assert (
        main(
            [
                "analyze",
                "--input",
                str(log_file),
                "--format",
                "linux",
                "--year",
                "2026",
                "--out",
                str(out_plain),
            ]
        )
        == 0
    )

    monkeypatch.setenv("AUTHWATCH_LLM_API_KEY", "test-placeholder-token")
    fake_resp = _FakeHTTPResponse(
        {
            "choices": [
                {
                    "message": {
                        "content": (
                            "Five failed SSH logins for admin occurred from 203.0.113.10. "
                            "Verify firewall blocks and confirm no successful login followed."
                        )
                    }
                }
            ]
        }
    )

    out_llm = tmp_path / "llm"
    with patch("urllib.request.urlopen", return_value=fake_resp) as mock_open:
        rc = main(
            [
                "analyze",
                "--input",
                str(log_file),
                "--format",
                "linux",
                "--year",
                "2026",
                "--out",
                str(out_llm),
                "--llm-summary",
            ]
        )
    assert rc == 0
    assert mock_open.call_count == 1

    # Raw structured alert payload never sends raw log evidence to the LLM
    sent_req = mock_open.call_args.args[0]
    sent_body = json.loads(sent_req.data.decode("utf-8"))
    assert "evidence" not in sent_body["messages"][1]["content"]

    # Detection alerts must match identically
    plain_alerts = json.loads((out_plain / "alerts.json").read_text(encoding="utf-8"))["alerts"]
    llm_alerts = json.loads((out_llm / "alerts.json").read_text(encoding="utf-8"))["alerts"]
    assert plain_alerts == llm_alerts

    # Markdown report includes the optional triage summary note
    md_text = (out_llm / "incident_report.md").read_text(encoding="utf-8")
    assert "Triage summary (optional LLM summary layer):" in md_text
    assert "Five failed SSH logins for admin occurred from 203.0.113.10." in md_text
