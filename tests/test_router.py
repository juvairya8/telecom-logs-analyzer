"""Router behavior: Cisco syslog must win over stray 'adb' words in mixed logs."""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from router import route_log_text  # noqa: E402


def test_cisco_syslog_tokens_force_network_over_system_score():
    text = "\n".join(
        [
            "May  1 10:00:00.123 SW %LINK-3-UPDOWN: Interface GigabitEthernet1/0/1, changed state to down",
            "May  1 10:00:01.456 SW %LINEPROTO-5-UPDOWN: Line protocol on Interface GigabitEthernet1/0/1, changed state to down",
            "May  1 10:00:02.789 SW %SYS-5-CONFIG_I: Configured from console by admin",
            # Noise that used to flip some heuristics toward "system":
            "some line mentions adb and logcat in a comment",
        ]
    )
    out = route_log_text(text)
    assert out["log_type"] == "network"
    assert out["parser_type"] == "cisco"
    assert int(out["cisco_syslog_hits"]) >= 2


def test_pure_adb_routes_to_system():
    text = (
        "09-17 14:39:37.123  1234  5678 E ActivityManager: App crashed\n"
        "09-17 14:39:37.200  1234  5678 W WindowManager: Slow window\n"
    )
    out = route_log_text(text)
    assert out["log_type"] == "system"
    assert out["parser_type"] == "adb"


def test_no_pattern_routes_to_generic():
    out = route_log_text("hello\nworld\nplain text only\n")
    assert out["log_type"] == "generic"
    assert out["parser_type"] == "generic"
