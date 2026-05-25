import pandas as pd

try:
    from sklearn.ensemble import IsolationForest
except Exception:  # keeps app usable even if sklearn is not installed yet
    IsolationForest = None


def build_ml_features(df: pd.DataFrame) -> pd.DataFrame:
    features = pd.DataFrame(index=df.index)
    features["severity"] = pd.to_numeric(df.get("severity"), errors="coerce").fillna(7)
    features["processing_time_ms"] = pd.to_numeric(df.get("processing_time_ms"), errors="coerce").fillna(0)
    features["has_interface"] = df.get("interface", pd.Series(index=df.index)).notna().astype(int)
    features["has_user"] = df.get("username", pd.Series(index=df.index)).notna().astype(int)
    features["has_mac"] = df.get("mac_address", pd.Series(index=df.index)).notna().astype(int)
    features["is_error_or_critical"] = features["severity"].le(3).astype(int)
    features["message_length"] = df.get("raw_line", pd.Series("", index=df.index)).fillna("").astype(str).str.len()

    for c in ["line_length", "digit_ratio", "word_count", "parsed_hour"]:
        if c in df.columns:
            features[c] = pd.to_numeric(df[c], errors="coerce").fillna(0)

    # Frequency features help the model notice rare event types, users, and interfaces.
    for col in ["event_code", "interface", "username", "adb_tag", "log_family"]:
        if col in df.columns:
            counts = df[col].fillna("UNKNOWN").value_counts()
            features[f"{col}_frequency"] = df[col].fillna("UNKNOWN").map(counts).fillna(0)

    return features.fillna(0)


def detect_ml_anomalies(df: pd.DataFrame, contamination: float = 0.08) -> pd.DataFrame:
    if df.empty:
        return pd.DataFrame()
    if IsolationForest is None:
        return pd.DataFrame({
            "issue_type": ["ML Not Available"],
            "severity": ["Info"],
            "details": ["Install scikit-learn using pip install -r requirements.txt to enable ML anomaly detection."],
            "recommendation": ["Install dependencies and rerun the dashboard."],
        })

    features = build_ml_features(df)
    if len(features) < 10:
        return pd.DataFrame({
            "issue_type": ["Insufficient ML Data"],
            "severity": ["Info"],
            "details": ["Need at least 10 parsed log rows for useful Isolation Forest detection."],
            "recommendation": ["Upload a larger log file or combine multiple logs."],
        })

    model = IsolationForest(n_estimators=200, contamination=contamination, random_state=42)
    labels = model.fit_predict(features)
    scores = model.decision_function(features)

    result = df.copy()
    result["ml_anomaly"] = labels == -1
    result["ml_score"] = scores
    anomalies = result[result["ml_anomaly"]].copy()
    if anomalies.empty:
        return pd.DataFrame()

    anomalies = anomalies.sort_values("ml_score").head(50)
    return pd.DataFrame({
        "issue_type": "ML Anomaly",
        "severity": "Medium",
        "details": anomalies.apply(
            lambda row: f"Rare/unusual row: event={row.get('event_code')}, interface={row.get('interface')}, user={row.get('username')}, score={row.get('ml_score'):.4f}",
            axis=1,
        ),
        "recommendation": "Review this event because its combination of severity, event type, interface/user, and message pattern is unusual compared to the rest of the file.",
        "raw_line": anomalies.get("raw_line"),
    })
