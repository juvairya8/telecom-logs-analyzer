"""Generic / hybrid parser behavior."""

from __future__ import annotations

import sys
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from parser import parse_line, parse_file  # noqa: E402


def test_auto_generic_plain_line():
    row = parse_line("hello world this is not syslog", log_type="auto")
    assert row["log_type"] == "generic_text"
    assert row["log_family"] == "unknown"
    assert row["line_length"] == len("hello world this is not syslog")
    assert row["word_count"] == 6


def test_auto_cisco_when_syslog_token():
    line = "May  1 10:00:00.123 SW %LINK-3-UPDOWN: Interface Gi1/0/1, changed state to down"
    row = parse_line(line, log_type="auto")
    assert row["log_type"] == "cisco_syslog"
    assert row["log_family"] == "cisco"
    assert row["event_code"] is not None


def test_forced_generic_mode(tmp_path):
    p = tmp_path / "x.log"
    p.write_text("line one\nline two\n", encoding="utf-8")
    df = parse_file(str(p), log_type="generic")
    assert len(df) == 2
    assert (df["log_type"] == "generic_text").all()
