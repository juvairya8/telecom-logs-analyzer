"""Tunable thresholds for parsers and anomaly rules."""

# Rule-based anomaly_detector
PROCESS_HOG_THRESHOLD_MS = 900
INTERFACE_STATE_EVENT_THRESHOLD = 4
LOGIN_BURST_THRESHOLD = 5
# Phase 4 / router: how much of the file to scan for pattern scores (start of file)
ROUTER_SAMPLE_MAX_CHARS = 50_000

# log_statistics
IQR_MULTIPLIER = 1.5
ZSCORE_THRESHOLD = 3.0
PREDICTIVE_CHUNK_LINES = 500

