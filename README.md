# Telecom Log Analysis and Anomaly Detection System

## 1. Project Overview

This project analyzes telecom/network logs such as Cisco switch logs, router logs, ADB logs, firewall logs, SNMP traps, NetFlow records, and authentication logs.

The goal is to convert raw logs into structured data, perform analysis, detect anomalies, and provide actionable recommendations.

Current test input logs included in this package:

- `data/raw_logs/10.1.1.16 Switch logs.txt`
- `data/raw_logs/10.1.3.17 - Recent switch logs.txt`

These logs include process hog events, interface up/down events, MAC flapping, login/logout events, configuration changes, stack events, licensing warnings, and transceiver warnings.

---

## 2. Project Objectives

- Parse telecom logs into structured CSV data.
- Extract useful fields such as timestamp, device IP, severity, event type, interface, user, source IP, VLAN, MAC address, and message.
- Perform statistical analysis on events.
- Detect network anomalies.
- Generate recommended resolution steps.
- Show results in a Streamlit dashboard.

---

## 3. Supported Log Types

Initial support:

- Cisco switch/router syslogs

Future support:

- ADB logs
- Firewall logs
- SNMP traps
- NetFlow/IPFIX logs
- CDR/xDR logs
- AAA authentication logs
- Application/service logs

---

## 4. Architecture

```text
Raw Log Files
    ↓
Parser
    ↓
Structured CSV
    ↓
Analysis Engine
    ↓
Anomaly Detector
    ↓
Recommendation Engine
    ↓
Streamlit Dashboard
```

---

## 5. Project Structure

```text
telecom-log-analyzer/

├── app.py
├── requirements.txt
├── README.md
│
├── data/
│   ├── raw_logs/
│   │   ├── 10.1.1.16 Switch logs.txt
│   │   └── 10.1.3.17 - Recent switch logs.txt
│   │
│   └── parsed_logs/
│
└── src/
    ├── parser.py
    ├── analyzer.py
    ├── anomaly_detector.py
    └── recommendations.py
```

---

## 6. Step-by-Step Implementation

### Step 1: Add raw log files

Place log files inside:

```text
data/raw_logs/
```

Example:

```text
data/raw_logs/10.1.3.17 - Recent switch logs.txt
```

---

### Step 2: Parse logs

Run:

```bash
python src/parser.py "data/raw_logs/10.1.3.17 - Recent switch logs.txt" "data/parsed_logs/parsed_logs.csv"
```

This converts raw logs into structured CSV.

Extracted fields:

- raw_timestamp
- device_ip
- facility
- severity
- mnemonic
- event_code
- interface
- state
- username
- source_ip
- vlan
- mac_address
- processing_time_ms
- message
- raw_line

---

### Step 3: Analyze logs

Run:

```bash
python src/analyzer.py "data/parsed_logs/parsed_logs.csv"
```

This shows:

- event counts
- severity counts
- top interfaces
- top users
- MAC flap events
- process hog statistics

---

### Step 4: Detect anomalies

Run:

```bash
python src/anomaly_detector.py "data/parsed_logs/parsed_logs.csv"
```

Detects:

- interface flapping
- MAC flapping
- process hog events
- configuration changes
- unsupported transceiver events
- license expiry warnings
- repeated login activity

---

### Step 5: Open dashboard

Run:

```bash
streamlit run app.py
```

Dashboard pages:

1. Upload/Select Log File
2. Parsed Logs
3. Event Summary
4. Interface Analysis
5. User Activity
6. Anomaly Detection
7. Recommendations

---

## 7. Anomaly Rules

| Anomaly | Rule |
|---|---|
| Interface flap | Same interface has repeated up/down events |
| MAC flap | `MACFLAP_NOTIF` event detected |
| Process hog | Processing time greater than 900 ms |
| Config change | `CONFIG_I` or `CONFIG_P` event detected |
| Unsupported transceiver | `TRANSCEIVER-3-NOT_SUPPORTED` detected |
| License issue | `EVAL_EXPIRED_WARNING` detected |
| Login burst | Same user logs in many times |

---

## 8. Resolution Recommendations

| Issue | Suggested Action |
|---|---|
| Interface flap | Check cable, SFP, remote peer, port errors, and interface counters |
| MAC flap | Check L2 loop, STP, port-channel, duplicate uplinks, and VLAN design |
| Process hog | Check CPU, process health, IOS-XE bugs, and software upgrade path |
| Config change | Verify change ticket, user, time, and configuration diff |
| Login anomaly | Verify source IP, user identity, AAA logs, and access policy |
| Unsupported transceiver | Replace with supported module or validate compatibility matrix |
| License expiry | Check Cisco Smart License status and renew/fix registration |

---

## 9. Tech Stack

- Python
- Pandas
- Regex
- Streamlit
- Plotly

Optional future stack:

- SQLite/PostgreSQL
- Elasticsearch/OpenSearch
- Kafka
- Scikit-learn

---

## 10. Installation

```bash
pip install -r requirements.txt
```

---

## 11. Run Full Project

```bash
streamlit run app.py
```

---

## 12. Future Enhancements

- Add ADB parser
- Add firewall parser
- Add SNMP trap parser
- Add ML anomaly detection with Isolation Forest
- Add real-time syslog ingestion
- Add alerting via email/Slack
- Add root-cause correlation engine
- Add Elasticsearch dashboard

---

## 13. MVP Deliverables

- Raw log upload
- Cisco syslog parser
- Structured CSV output
- Event summary
- Interface issue detection
- MAC flap detection
- User login analysis
- Config-change detection
- Recommendation dashboard

---

# Added Advanced Features

## 1. ADB Log Parser

The parser now supports basic Android ADB/logcat lines in addition to Cisco syslog lines.

Supported ADB format example:

```text
09-17 14:39:37.123  1234  5678 E ActivityManager: App crashed
```

Extracted fields:

| Field | Meaning |
|---|---|
| `log_type` | `adb_logcat` or `cisco_syslog` |
| `adb_pid` | Android process ID |
| `adb_tid` | Android thread ID |
| `adb_level` | Log level: V, D, I, W, E, F |
| `adb_tag` | Android component/tag |
| `message` | Log message |
| `severity` | Converted severity value for unified analysis |

ADB severity mapping:

| ADB Level | Meaning | Mapped Severity |
|---|---|---|
| V | Verbose | 7 |
| D | Debug | 7 |
| I | Info | 6 |
| W | Warning | 4 |
| E | Error | 3 |
| F | Fatal | 2 |

## 2. SQLite Database Storage

The project now includes `src/database.py`.

It can:

- save parsed logs into SQLite
- load all parsed logs from SQLite
- clear the database table

Default database path:

```text
data/telecom_logs.db
```

Main functions:

```python
save_logs_to_sqlite(df)
load_logs_from_sqlite()
clear_sqlite_table()
```

This allows the project to combine multiple parsed log files and analyze them together.

## 3. Machine Learning Anomaly Detection

The project now includes `src/ml_anomaly.py`.

It uses:

```text
Isolation Forest
```

The ML model checks unusual combinations of:

- severity
- process timing
- event frequency
- interface frequency
- username frequency
- ADB tag frequency
- message length
- whether the row has MAC/interface/user data

Important note:

```text
Rule-based anomalies are confirmed logic-based issues.
ML anomalies are suspicious/unusual rows that need human review.
```

## Updated Dashboard Features

The Streamlit dashboard now supports:

- Cisco syslog parsing
- ADB logcat parsing
- automatic log type detection
- CSV export
- SQLite database storage
- analysis from selected CSV or SQLite database
- rule-based anomaly detection
- ML anomaly detection using Isolation Forest

## Updated Run Command

```bash
pip install -r requirements.txt
streamlit run app.py
```

## Updated Project Flow

```text
Upload Cisco/ADB log
        ↓
Auto-detect log type
        ↓
Parse fields
        ↓
Save CSV
        ↓
Optionally save into SQLite
        ↓
Run statistical analysis
        ↓
Run rule-based anomaly detection
        ↓
Run ML anomaly detection
        ↓
Show recommendations in dashboard
```

## What to Improve Next

Future improvements:

1. Add router/firewall-specific parsers.
2. Add SNMP trap parser.
3. Add NetFlow/IPFIX analysis.
4. Add time-series anomaly detection.
5. Add PDF/Excel report export.
6. Add real-time syslog listener.
7. Add authentication and role-based dashboard access.

---

## 12. Phase 4: Data Analyzer Agent Setup

Phase 4 adds an automation layer on top of the existing parser, analyzer, anomaly detector, recommendation engine, and dashboard.

### What Phase 4 Adds

```text
Raw Log File
    ↓
Phase 4 Router
    ↓
Correct Parser / Analyzer Path
    ↓
Rule-Based + ML Anomaly Detection
    ↓
Fixed JSON Output
    ↓
Dashboard / Saved JSON Result
```

### New Phase 4 Files

| File | Purpose |
|---|---|
| `src/router.py` | Detects whether the uploaded log is network, system/ADB, security, or unknown. |
| `src/schema.py` | Forces every result into a fixed JSON format. |
| `src/error_handler.py` | Stops bad files safely and returns Schema Error instead of crashing. |
| `src/da_agent.py` | Main Phase 4 brain that connects routing, parsing, analysis, anomaly detection, recommendations, and JSON output. |

### Phase 4 Output Format

Successful output:

```json
{
  "status": "success",
  "phase": "Phase 4 - Data Analyzer Agent",
  "log_type": "network",
  "parser_type": "cisco",
  "summary": {},
  "anomalies": [],
  "recommendations": [],
  "output_files": {},
  "errors": []
}
```

Failed output:

```json
{
  "status": "failed",
  "phase": "Phase 4 - Data Analyzer Agent",
  "log_type": "unknown",
  "parser_type": "unknown",
  "summary": {},
  "anomalies": [],
  "recommendations": [],
  "errors": [
    {
      "error_type": "Schema Error",
      "message": "Unsupported or invalid log format"
    }
  ]
}
```

### How to Run Phase 4 from Dashboard

```bash
streamlit run app.py
```

Then:

1. Upload/select a `.txt` or `.log` file.
2. Click **Run Phase 4 DA Agent** from the sidebar.
3. Check the **Phase 4: Data Analyzer Agent Output** section.
4. JSON and parsed CSV outputs are saved in:

```text
data/phase4_outputs/
```

### How to Run Phase 4 from Terminal

```bash
python src/da_agent.py "data/raw_logs/10.1.1.16 Switch logs.txt" --output-dir data/phase4_outputs
```

### Expected Output Explanation

| Output Field | Meaning |
|---|---|
| `status` | `success` if analysis completed, `failed` if validation or processing failed. |
| `log_type` | Router result such as `network`, `system`, `security`, or `unknown`. |
| `parser_type` | Actual parser used: `cisco` or `adb`. |
| `summary` | Total rows, event summary, severity summary, top interfaces, users, and process stats. |
| `anomalies` | Rule-based and ML anomaly records. |
| `recommendations` | Unique action items based on detected anomaly types. |
| `output_files` | Saved parsed CSV and JSON result file paths. |
| `errors` | Schema or processing errors if the file is invalid. |

### Manager Submission Summary

Phase 4 has been added successfully. The system now contains a Data Analyzer Agent that automatically routes logs, validates files, produces a fixed JSON schema, handles invalid inputs safely, and saves Phase 4 outputs for review/submission.
