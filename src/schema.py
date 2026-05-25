"""Phase 4 fixed JSON response schema for the Data Analyzer Agent."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Dict, List, Optional


def success_response(
    log_type: str,
    parser_type: str,
    summary: Dict[str, Any],
    anomalies: List[Dict[str, Any]],
    recommendations: List[Dict[str, Any]],
    output_files: Optional[Dict[str, str]] = None,
) -> Dict[str, Any]:
    """Return a fixed success format for every valid analysis result."""
    return {
        "status": "success",
        "phase": "Phase 4 - Data Analyzer Agent",
        "log_type": log_type,
        "parser_type": parser_type,
        "generated_at": datetime.utcnow().isoformat(timespec="seconds") + "Z",
        "summary": summary,
        "anomalies": anomalies,
        "recommendations": recommendations,
        "output_files": output_files or {},
        "errors": [],
    }


def error_response(error_type: str, message: str, details: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Return a fixed error format instead of allowing the app to crash."""
    return {
        "status": "failed",
        "phase": "Phase 4 - Data Analyzer Agent",
        "log_type": "unknown",
        "parser_type": "unknown",
        "generated_at": datetime.utcnow().isoformat(timespec="seconds") + "Z",
        "summary": {},
        "anomalies": [],
        "recommendations": [],
        "output_files": {},
        "errors": [
            {
                "error_type": error_type,
                "message": message,
                "details": details or {},
            }
        ],
    }
