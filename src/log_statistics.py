"""Univariate / multivariate statistics and lightweight predictive views for parsed log DataFrames."""

from __future__ import annotations

from typing import List, Optional, Tuple

import numpy as np
import pandas as pd

from config import IQR_MULTIPLIER, PREDICTIVE_CHUNK_LINES, ZSCORE_THRESHOLD

try:
    from sklearn.decomposition import PCA
except Exception:
    PCA = None


def default_numeric_columns(df: pd.DataFrame) -> List[str]:
    """Columns to use for numeric stats if present."""
    candidates = [
        "severity",
        "processing_time_ms",
        "line_length",
        "digit_ratio",
        "word_count",
        "parsed_hour",
        "adb_pid",
        "adb_tid",
    ]
    return [c for c in candidates if c in df.columns]


def univariate_numeric_summary(df: pd.DataFrame, cols: Optional[List[str]] = None) -> pd.DataFrame:
    cols = cols or default_numeric_columns(df)
    rows = []
    for c in cols:
        s = pd.to_numeric(df[c], errors="coerce").dropna()
        if s.empty:
            rows.append({"column": c, "count": 0, "mean": np.nan, "std": np.nan, "min": np.nan, "max": np.nan})
            continue
        q1, q3 = s.quantile(0.25), s.quantile(0.75)
        iqr = q3 - q1
        lo = q1 - IQR_MULTIPLIER * iqr
        hi = q3 + IQR_MULTIPLIER * iqr
        iqr_out = int(((s < lo) | (s > hi)).sum())
        std0 = s.std(ddof=0)
        denom = float(std0) if std0 and std0 > 1e-12 else 1.0
        z = (s - s.mean()) / denom
        z_out = int((z.abs() > ZSCORE_THRESHOLD).sum())
        rows.append(
            {
                "column": c,
                "count": int(s.shape[0]),
                "mean": float(s.mean()),
                "std": float(s.std(ddof=0)) if s.shape[0] > 1 else 0.0,
                "min": float(s.min()),
                "max": float(s.max()),
                "q25": float(q1),
                "q75": float(q3),
                "iqr_outliers": iqr_out,
                "zscore_outliers_gt3": z_out,
            }
        )
    return pd.DataFrame(rows)


def categorical_topk(df: pd.DataFrame, column: str, k: int = 15) -> pd.DataFrame:
    if column not in df.columns:
        return pd.DataFrame()
    vc = df[column].fillna("(null)").astype(str).value_counts().head(k).reset_index()
    vc.columns = [column, "count"]
    total = len(df)
    vc["pct"] = (100.0 * vc["count"] / total).round(2)
    return vc


def rare_categories(df: pd.DataFrame, column: str, max_count: int = 2) -> pd.DataFrame:
    """Tags/categories that appear at most max_count times (noise / rare events)."""
    if column not in df.columns:
        return pd.DataFrame()
    vc = df[column].fillna("(null)").astype(str).value_counts()
    rare = vc[vc <= max_count].reset_index()
    if rare.empty:
        return pd.DataFrame(columns=[column, "count"])
    rare.columns = [column, "count"]
    return rare.sort_values("count")


def correlation_numeric(df: pd.DataFrame, cols: Optional[List[str]] = None, min_periods: int = 3) -> pd.DataFrame:
    cols = cols or default_numeric_columns(df)
    use = [c for c in cols if c in df.columns]
    
    if len(use) < 2:
        return pd.DataFrame()
    
    # Convert the selected columns into numeric format
    num = df[use].apply(pd.to_numeric, errors="coerce")
    
    if num.dropna(how="all").shape[0] < min_periods:
        return pd.DataFrame()
    
    # Calculate correlation and replace NaN values with 0
    # This prevents black spots or empty areas in the heatmap
    corr = num.corr(min_periods=min_periods).fillna(0)
    
    return corr


def pca_two_components(
    df: pd.DataFrame, cols: Optional[List[str]] = None
) -> Tuple[Optional[pd.DataFrame], Optional[List[float]]]:
    """Return (coordinates DataFrame with PC1, PC2, explained_variance_ratio list) or (None, None)."""
    if PCA is None:
        return None, None
    cols = cols or default_numeric_columns(df)
    use = [c for c in cols if c in df.columns]
    if len(use) < 2:
        return None, None
    num = df[use].apply(pd.to_numeric, errors="coerce").fillna(0.0)
    if len(num) < 10:
        return None, None
    try:
        n_comp = min(2, len(use))
        pca = PCA(n_components=n_comp, random_state=42)
        coords = pca.fit_transform(num.values)
        out = pd.DataFrame(coords[:, :n_comp], columns=[f"PC{i+1}" for i in range(n_comp)])
        var = [float(x) for x in pca.explained_variance_ratio_]
        return out, var
    except Exception:
        return None, None


def chunk_line_volume(df: pd.DataFrame, chunk_size: int = PREDICTIVE_CHUNK_LINES) -> pd.DataFrame:
    """Predictive-lite: events per fixed-size line chunk + 3-chunk moving average (no timestamps required)."""
    n = len(df)
    if n == 0:
        return pd.DataFrame(columns=["chunk_index", "line_count", "ma3"])
    chunks = []
    for start in range(0, n, chunk_size):
        end = min(start + chunk_size, n)
        chunks.append({"chunk_index": start // chunk_size, "line_count": end - start})
    out = pd.DataFrame(chunks)
    out["ma3"] = out["line_count"].rolling(window=3, min_periods=1).mean()
    return out

from typing import Dict, Any
def forecast_naive_next_chunk(last_ma: float) -> Dict[str, Any]:
    """Naive one-step forecast: next chunk volume ~= last moving average."""
    return {"method": "naive_ma", "predicted_next_chunk_lines": round(float(last_ma), 2)}
