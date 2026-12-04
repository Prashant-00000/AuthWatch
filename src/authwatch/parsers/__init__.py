"""Log parsers for Linux auth.log and Windows Security CSV exports."""

from __future__ import annotations

from pathlib import Path

from authwatch.models import ParseResult
from authwatch.parsers.linux import parse_linux_lines
from authwatch.parsers.windows import parse_windows_lines

SUPPORTED_FORMATS = ("linux", "windows")


def parse_file(
    path: Path | str,
    log_format: str,
    year: int | None = None,
) -> ParseResult:
    """Parse an authentication log file into normalized ``Event`` objects.

    Args:
        path: Path to the log file.
        log_format: Input format, either ``"linux"`` or ``"windows"``.
        year: Reference year for BSD syslog timestamps (used when
            ``log_format == "linux"``). Defaults to the current year.

    Returns:
        ``ParseResult`` containing normalized events and skipped-line counts.

    Raises:
        FileNotFoundError: If ``path`` does not exist.
        ValueError: If ``log_format`` is unsupported.
    """
    fmt = log_format.strip().lower()
    if fmt not in SUPPORTED_FORMATS:
        raise ValueError(
            f"Unsupported log format {log_format!r}; expected one of {SUPPORTED_FORMATS}"
        )

    file_path = Path(path)
    if not file_path.is_file():
        raise FileNotFoundError(f"Input log file not found: {file_path}")

    with file_path.open("r", encoding="utf-8-sig", errors="replace") as fh:
        lines = fh.read().splitlines()

    if fmt == "linux":
        return parse_linux_lines(lines, year=year)
    return parse_windows_lines(lines)


__all__ = ["SUPPORTED_FORMATS", "parse_file", "parse_linux_lines", "parse_windows_lines"]
