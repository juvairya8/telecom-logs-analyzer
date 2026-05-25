"""License anomaly rule: specific patterns only, not generic 'license' mentions."""

from __future__ import annotations

import sys
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from anomaly_detector import detect_anomalies  # noqa: E402


def test_no_license_warning_for_generic_license_word():
    df = pd.DataFrame(
        [
            {
                "interface": None,
                "state": None,
                "mnemonic": "GENERIC",
                "message": "User typed license ? in help context",
                "processing_time_ms": None,
                "event_code": None,
                "username": None,
                "mac_address": None,
                "device_ip": "10.0.0.1",
            }
        ]
    )
    out = detect_anomalies(df)
    assert out.empty or "License Warning" not in out["issue_type"].values


def test_license_warning_on_eval_expired():
    df = pd.DataFrame(
        [
            {
                "interface": None,
                "state": None,
                "mnemonic": "EVAL_EXPIRED_WARNING",
                "message": "Evaluation period expired",
                "processing_time_ms": None,
                "event_code": "LICENSE-4-EVAL_EXPIRED",
                "username": None,
                "mac_address": None,
                "device_ip": "10.0.0.1",
            }
        ]
    )
    out = detect_anomalies(df)
    assert not out.empty
    assert "License Warning" in out["issue_type"].values
