"""Phase 4 validation and safety checks."""

from __future__ import annotations

from pathlib import Path
from typing import Optional, Dict, Any

from schema import error_response


def validate_input_file(input_path: str) -> Optional[Dict[str, Any]]:
    """Validate a log file before parsing. Returns an error response or None."""
    path = Path(input_path)

    if not path.exists():
        return error_response("Schema Error", "Input log file does not exist", {"path": str(path)})

    if path.suffix.lower() not in {".txt", ".log"}:
        return error_response(
            "Schema Error",
            "Unsupported file extension. Please use .txt or .log files.",
            {"file_name": path.name},
        )

    if path.stat().st_size == 0:
        return error_response("Schema Error", "Input log file is empty", {"file_name": path.name})

    return None


def validate_log_text(log_text: str) -> Optional[Dict[str, Any]]:
    """Validate raw log text before routing."""
    if not log_text or not log_text.strip():
        return error_response("Schema Error", "Log file is empty or unreadable")

    non_empty_lines = [line for line in log_text.splitlines() if line.strip()]
    if len(non_empty_lines) < 2:
        return error_response(
            "Schema Error",
            "Log file has too few valid lines for analysis",
            {"valid_line_count": len(non_empty_lines)},
        )

    return None
