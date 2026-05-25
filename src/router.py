from __future__ import annotations
import re
from typing import Dict

"""Phase 4 routing logic for telecom log files.

The router reads a small text sample and decides which analyzer/parser path should run.
"""


from config import ROUTER_SAMPLE_MAX_CHARS
NETWORK_PATTERNS = [
    r"%[A-Z0-9_]+-\d-[A-Z0-9_]+",  # Cisco syslog event format
    r"\bInterface\s+[A-Za-z]+[A-Za-z0-9/-]+",
    r"\bVlan\d+\b",
    r"\bMACFLAP\b",
    r"\bLINEPROTO\b",
    r"\bLINK-\d-UPDOWN\b",
]

SYSTEM_PATTERNS = [
    r"\bAndroidRuntime\b",
    r"\blogcat\b",
    r"\badb\b",
    r"\d{2}-\d{2}\s+\d{2}:\d{2}:\d{2}\.\d+\s+\d+\s+\d+\s+[VDIWEF]\s+[^:]+:",
    r"[VDIWEF]/[^\(]+\(\s*\d+\):",
]

SECURITY_PATTERNS = [
    r"\bLOGIN_SUCCESS\b",
    r"\bLOGIN_FAILED\b",
    r"\bAAA\b",
    r"\bauthentication\b",
    r"\bauthorization\b",
    r"\bSEC_LOGIN\b",
]


def _score_patterns(text: str, patterns: list[str]) -> int:
    return sum(1 for pattern in patterns if re.search(pattern, text, flags=re.IGNORECASE))


# Strong Cisco IOS syslog token: %FACILITY-severity-MNEMONIC:
_CISCO_SYSLOG_TOKEN = re.compile(r"%[A-Z0-9_]+-\d-[A-Z0-9_]+")


def route_log_text(log_text: str) -> Dict[str, str]:
    """Return route metadata for a raw log string."""
    sample = log_text[:ROUTER_SAMPLE_MAX_CHARS]
    cisco_syslog_hits = len(_CISCO_SYSLOG_TOKEN.findall(sample))

    scores = {
        "network": _score_patterns(sample, NETWORK_PATTERNS),
        "system": _score_patterns(sample, SYSTEM_PATTERNS),
        "security": _score_patterns(sample, SECURITY_PATTERNS),
    }

    if max(scores.values()) == 0:
        # Generic fallback: still run line-level pipeline (any log file).
        return {
            "log_type": "generic",
            "parser_type": "generic",
            "reason": "No network/system/security pattern match — using generic line parser",
            "scores": str(scores),
            "cisco_syslog_hits": str(cisco_syslog_hits),
        }

    # Priority rule:
    # 1. Many Cisco %FACILITY-sev-MNEMONIC tokens => network/Cisco parser (fixes mixed noise).
    # 2. Else ADB/logcat patterns win when system score >= network.
    # 3. Else network when switch patterns exist.
    # 4. Else security-only style logs.
    if cisco_syslog_hits >= 2 and scores["network"] > 0:
        best_log_type = "network"
    elif scores["system"] > 0 and scores["system"] >= scores["network"]:
        best_log_type = "system"
    elif scores["network"] > 0:
        best_log_type = "network"
    else:
        best_log_type = "security"

    # Existing parser supports Cisco-like network/security logs and ADB system logs.
    parser_type = "adb" if best_log_type == "system" else "cisco"
    return {
        "log_type": best_log_type,
        "parser_type": parser_type,
        "reason": f"Priority routing selected: {best_log_type}",
        "scores": str(scores),
        "cisco_syslog_hits": str(cisco_syslog_hits),
    }
