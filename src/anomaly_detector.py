import re
import sys

import pandas as pd

from config import (
    INTERFACE_STATE_EVENT_THRESHOLD,
    LOGIN_BURST_THRESHOLD,
    PROCESS_HOG_THRESHOLD_MS,
)
from recommendations import get_recommendation

# Avoid flagging every line that mentions "license" (e.g. "license install" help text).
_LICENSE_MSG = re.compile(
    r"EVAL_EXPIRED|EVAL_EXPIRED_WARNING|Evaluation period expired|"
    r"SMART_LICENS|SMART_LICENSING|"
    r"license(?:\s+|\s*:\s*)(?:grace|expir|expired|violation|denied|not\s+found)|"
    r"entitlement.*expir|"
    r"License\s+count\s+violation",
    re.IGNORECASE,
)


def detect_anomalies(df: pd.DataFrame) -> pd.DataFrame:
    anomalies = []

    # Interface flaps: interface with repeated up/down messages
    interface_events = df[df["interface"].notna() & df["state"].notna()]
    if not interface_events.empty:
        counts = interface_events.groupby("interface").size().reset_index(name="event_count")
        for _, row in counts[counts["event_count"] >= INTERFACE_STATE_EVENT_THRESHOLD].iterrows():
            anomalies.append({
                "issue_type": "Interface Flap",
                "severity": "High",
                "entity": row["interface"],
                "evidence": f"{int(row['event_count'])} up/down or line protocol state changes found",
                "recommendation": get_recommendation("Interface Flap"),
            })

    # MAC flapping
    mac_flaps = df[df["mnemonic"].fillna("").str.contains("MACFLAP", case=False, na=False)]
    for _, row in mac_flaps.iterrows():
        anomalies.append({
            "issue_type": "MAC Flap",
            "severity": "Critical",
            "entity": row.get("mac_address") or "Unknown MAC",
            "evidence": row.get("message"),
            "recommendation": get_recommendation("MAC Flap"),
        })

    # Process hog
    process_hogs = df[df["processing_time_ms"].fillna(0) > PROCESS_HOG_THRESHOLD_MS]
    for _, row in process_hogs.iterrows():
        anomalies.append({
            "issue_type": "Process Hog",
            "severity": "Medium",
            "entity": row.get("device_ip") or "Unknown device",
            "evidence": f"Processing time {int(row['processing_time_ms'])} ms",
            "recommendation": get_recommendation("Process Hog"),
        })

    # Config changes
    config_changes = df[df["mnemonic"].fillna("").str.contains("CONFIG", case=False, na=False)]
    for _, row in config_changes.iterrows():
        anomalies.append({
            "issue_type": "Config Change",
            "severity": "Medium",
            "entity": row.get("username") or "Unknown user",
            "evidence": row.get("message"),
            "recommendation": get_recommendation("Config Change"),
        })

    # Unsupported transceivers
    unsupported = df[df["event_code"].fillna("").str.contains("TRANSCEIVER-3-NOT_SUPPORTED", case=False, na=False)]
    for _, row in unsupported.iterrows():
        anomalies.append({
            "issue_type": "Unsupported Transceiver",
            "severity": "High",
            "entity": row.get("interface") or "Unknown interface",
            "evidence": row.get("message"),
            "recommendation": get_recommendation("Unsupported Transceiver"),
        })

    # License warning
    msg = df["message"].fillna("").astype(str)
    mne = df["mnemonic"].fillna("").astype(str)
    license_mask = msg.str.contains(_LICENSE_MSG, na=False) | mne.str.contains(
        r"EVAL_EXPIRED|SMART_LIC", case=False, na=False, regex=True
    )
    license_warnings = df[license_mask]
    for _, row in license_warnings.iterrows():
        anomalies.append({
            "issue_type": "License Warning",
            "severity": "Low",
            "entity": row.get("device_ip") or "Unknown device",
            "evidence": row.get("message"),
            "recommendation": get_recommendation("License Warning"),
        })

    # Login burst
    users = df[df["mnemonic"].fillna("").str.contains("LOGIN_SUCCESS", case=False, na=False)]
    if not users.empty:
        login_counts = users.groupby("username").size().reset_index(name="login_count")
        for _, row in login_counts[login_counts["login_count"] >= LOGIN_BURST_THRESHOLD].iterrows():
            anomalies.append({
                "issue_type": "Login Burst",
                "severity": "Medium",
                "entity": row["username"],
                "evidence": f"{int(row['login_count'])} successful logins detected",
                "recommendation": get_recommendation("Login Burst"),
            })

    return pd.DataFrame(anomalies)


def main():
    if len(sys.argv) < 2:
        print("Usage: python src/anomaly_detector.py <parsed_csv>")
        sys.exit(1)

    df = pd.read_csv(sys.argv[1])
    anomalies = detect_anomalies(df)
    if anomalies.empty:
        print("No anomalies detected")
    else:
        print(anomalies.to_string(index=False))


if __name__ == "__main__":
    main()
