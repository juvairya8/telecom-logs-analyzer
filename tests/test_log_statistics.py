"""log_statistics helpers."""

from __future__ import annotations

import sys
from pathlib import Path

import pandas as pd

ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from log_statistics import chunk_line_volume, univariate_numeric_summary  # noqa: E402


def test_univariate_summary_line_length():
    df = pd.DataFrame(
        {
            "line_length": [10, 20, 30, 100, 11],
            "severity": [3, 3, 4, 4, 3],
            "digit_ratio": [0.1, 0.2, 0.1, 0.5, 0.0],
            "word_count": [2, 3, 4, 10, 2],
            "parsed_hour": [1, 1, 2, 2, 1],
        }
    )
    u = univariate_numeric_summary(df)
    assert "line_length" in u["column"].values
    assert u.loc[u["column"] == "line_length", "count"].iloc[0] == 5


def test_chunk_volume():
    df = pd.DataFrame({"x": range(1200)})
    c = chunk_line_volume(df, chunk_size=500)
    assert len(c) == 3
    assert c["line_count"].tolist() == [500, 500, 200]
