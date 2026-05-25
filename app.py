from pathlib import Path
import sys

import pandas as pd
import plotly.express as px
import streamlit as st

ROOT = Path(__file__).parent
SRC = ROOT / "src"
sys.path.append(str(SRC))

from analyzer import event_summary, process_hog_stats, severity_summary, top_interfaces, top_users
from anomaly_detector import detect_anomalies
from da_agent import run_da_agent
from database import clear_sqlite_table, load_logs_from_sqlite, save_logs_to_sqlite, DB_PATH
from config import PREDICTIVE_CHUNK_LINES
from log_statistics import (
    categorical_topk,
    chunk_line_volume,
    correlation_numeric,
    forecast_naive_next_chunk,
    pca_two_components,
    rare_categories,
    univariate_numeric_summary,
)
from ml_anomaly import detect_ml_anomalies
from parser import parse_file
from phase4_flashcards import render_phase4_flashcards

RAW_DIR = ROOT / "data" / "raw_logs"
PARSED_DIR = ROOT / "data" / "parsed_logs"
PHASE4_DIR = ROOT / "data" / "phase4_outputs"
RAW_DIR.mkdir(parents=True, exist_ok=True)
PARSED_DIR.mkdir(parents=True, exist_ok=True)
PHASE4_DIR.mkdir(parents=True, exist_ok=True)


def _csv_display_label(path: Path) -> str:
    try:
        rel = path.relative_to(ROOT)
    except ValueError:
        rel = path
    return str(rel).replace("\\", "/")


st.set_page_config(page_title="Telecom Log Analyzer", layout="wide")
st.title("Telecom Log Analysis and Anomaly Detection System")
st.caption(
    "This screen has **two separate parts**: (1) **Phase 4** = quick summary in cards; "
    "(2) **Parsed log analysis** = detailed tables and charts. Both read the same log file from the sidebar."
)

with st.expander("How this page works — read this first", expanded=False):
    st.markdown(
        """
### Two blocks on one page

| Block | What it is | When you see it |
|-------|------------|------------------|
| **Phase 4 (top)** | One automated “agent” run: routing, summary, anomalies, recommendations as **flashcards / tabs**. You can **download JSON** from there. | After you click **Run Phase 4 DA Agent** in the sidebar. |
| **Parsed log analysis (below the line)** | Classic **tables + bar charts** (events, severity, interfaces, users, rule anomalies, ML). | After you have data: either **Parse selected log** (CSV) or Phase 4 (also writes a CSV), or load **SQLite** if you saved while parsing. |

### Suggested order (simplest path)

1. **Sidebar → Input:** upload a `.txt`/`.log` or pick a sample file. Leave **Log type** on **auto** unless something looks wrong.
2. **Parse selected log** — creates a CSV under `data/parsed_logs/` and optionally fills **SQLite** if the checkbox is on.
3. Scroll down: under **Parsed log analysis**, choose **Analyze source** → **Selected parsed CSV** and pick your CSV — you should see tables and charts.
4. Optional: **Run Phase 4 DA Agent** — fills the **top** section with flashcards and saves another CSV under `data/phase4_outputs/` if the run succeeds.

### If something looks empty

- **Phase 4 area** says “run from sidebar” until you press **Run Phase 4 DA Agent** once.
- **Tables/charts** need a non-empty **CSV** or **SQLite**. If you only ran Phase 4, pick the new file from `data/phase4_outputs/..._phase4_parsed.csv` in the **Parsed CSV** list, or use **SQLite** if you parsed with DB save enabled.
"""
    )

st.sidebar.header("Input")
raw_files = sorted(list(RAW_DIR.glob("*.txt")) + list(RAW_DIR.glob("*.log")))
file_names = [file.name for file in raw_files]

uploaded_file = st.sidebar.file_uploader("Upload log file", type=["txt", "log"])
selected_file = st.sidebar.selectbox("Or select existing sample log", file_names if file_names else ["No sample logs found"])
log_type = st.sidebar.radio(
    "Log type",
    ["auto", "cisco", "adb", "generic"],
    help="**auto** = hybrid (ADB → Cisco syslog token → else generic line). **generic** = every line as generic row (any file).",
)

if uploaded_file:
    input_path = RAW_DIR / uploaded_file.name
    input_path.write_bytes(uploaded_file.read())
else:
    input_path = RAW_DIR / selected_file if file_names else None

if not input_path or not input_path.exists():
    st.warning("Please upload or add a log file in data/raw_logs.")
    st.stop()

st.sidebar.subheader("Storage")
save_to_db = st.sidebar.checkbox("Save parsed rows to SQLite", value=True)
if st.sidebar.button("Clear SQLite database table"):
    clear_sqlite_table()
    st.sidebar.success("SQLite parsed_logs table cleared.")

if st.sidebar.button("Parse selected log"):
    df = parse_file(str(input_path), log_type=log_type)
    output_path = PARSED_DIR / f"{input_path.stem}_parsed.csv"
    df.to_csv(output_path, index=False)
    st.session_state["preferred_parsed_label"] = _csv_display_label(output_path)
    if save_to_db:
        saved_count = save_logs_to_sqlite(df)
        st.sidebar.success(f"Parsed {len(df)} lines and saved {saved_count} rows to SQLite")
    else:
        st.sidebar.success(f"Parsed {len(df)} lines")

st.sidebar.subheader("Phase 4 DA Agent")
phase4_contamination = st.sidebar.slider(
    "Phase 4 ML anomaly percentage",
    min_value=1,
    max_value=20,
    value=8,
    help="Used only by the ML anomaly detector inside the DA Agent.",
) / 100

if st.sidebar.button("Run Phase 4 DA Agent"):
    phase4_result = run_da_agent(
        str(input_path),
        output_dir=str(PHASE4_DIR),
        contamination=phase4_contamination,
    )
    st.session_state["phase4_result"] = phase4_result
    st.session_state["p4_anom_idx"] = 0
    if phase4_result.get("status") == "success":
        pcsv = (phase4_result.get("output_files") or {}).get("parsed_csv")
        if pcsv:
            p = Path(pcsv)
            if p.is_file():
                st.session_state["preferred_parsed_label"] = _csv_display_label(p)

# ---------- Phase 4 only: flashcards (no tables/charts here) ----------
if "phase4_result" in st.session_state:
    render_phase4_flashcards(st.session_state["phase4_result"])
    st.stop()
    st.stop()
else:
    st.info(
        "Run **Phase 4 DA Agent** from the sidebar to see the flashcard summary. "
        "Charts and tables for parsed logs are in the **Parsed log analysis** section below."
    )

st.divider()
st.subheader("Parsed log analysis")
st.caption(
    "This section is **independent** of Phase 4. It uses **Analyze source** in the sidebar (CSV or SQLite). "
    "If you see a stop message, create a CSV with **Parse selected log** or use Phase 4’s output CSV."
)

parsed_csv_list = sorted(PARSED_DIR.glob("*.csv"))
phase4_csv_list = sorted(PHASE4_DIR.glob("*_phase4_parsed.csv"))
db_preview = load_logs_from_sqlite()

csv_path_by_label = {_csv_display_label(p): p for p in (parsed_csv_list + phase4_csv_list)}
if len(csv_path_by_label) != len(parsed_csv_list) + len(phase4_csv_list):
    csv_path_by_label = {str(p): p for p in (parsed_csv_list + phase4_csv_list)}

source_choice = st.sidebar.radio(
    "Analyze source",
    ["Selected parsed CSV", "SQLite database"],
    help="CSV includes files from parsed_logs and phase4_outputs. SQLite aggregates rows from prior parses.",
)

df = pd.DataFrame()
parsed_path = None

if source_choice == "SQLite database":
    if not db_preview.empty:
        df = db_preview
        st.info(f"Loaded {len(df)} rows from SQLite: {DB_PATH}")
    elif csv_path_by_label:
        # Common confusion: SQLite is empty but user still chose "SQLite" — load newest CSV so tables still show.
        st.warning(
            "SQLite has **no rows** yet (parse with **Save parsed rows to SQLite** checked, or the DB was cleared). "
            "Loading the **newest parsed CSV** instead so the tables and charts below appear."
        )
        latest_path = max(csv_path_by_label.values(), key=lambda p: p.stat().st_mtime)
        parsed_path = latest_path
        df = pd.read_csv(parsed_path)
        st.caption(f"Using file: `{_csv_display_label(latest_path)}`")
    else:
        st.warning(
            "SQLite is empty and there is **no parsed CSV** in `data/parsed_logs` or `data/phase4_outputs`. "
            "Click **Parse selected log** or run **Phase 4 DA Agent** successfully first."
        )
        st.stop()
else:
    if not csv_path_by_label:
        if not db_preview.empty:
            st.warning(
                "No parsed CSV in `data/parsed_logs` or `data/phase4_outputs`. "
                "SQLite has rows — switch **Analyze source** to **SQLite database**, or create a CSV with **Parse selected log** / **Phase 4**."
            )
        else:
            st.info(
                "No parsed CSV yet. Click **Parse selected log** or **Run Phase 4 DA Agent** (writes CSV under `data/phase4_outputs/`), "
                "or load from SQLite after parsing with DB save enabled."
            )
        st.stop()
    label_list = sorted(csv_path_by_label.keys())
    pref = st.session_state.get("preferred_parsed_label")
    default_index = label_list.index(pref) if pref in label_list else 0
    default_index = min(default_index, len(label_list) - 1)
    parsed_label = st.sidebar.selectbox("Parsed CSV", label_list, index=default_index)
    parsed_path = csv_path_by_label[parsed_label]
    df = pd.read_csv(parsed_path)

if df.empty:
    st.warning("The selected data source has **0 rows**, so there is nothing to show in the tables. Re-parse or pick another CSV.")
    st.stop()

st.subheader("Parsed Log Data")
st.dataframe(df, use_container_width=True)

col1, col2, col3, col4, col5 = st.columns(5)
col1.metric("Total Lines", len(df))
col2.metric("Parsed Events", int(df["event_code"].notna().sum()) if "event_code" in df else 0)
col3.metric("Unique Interfaces", int(df["interface"].nunique()) if "interface" in df else 0)
col4.metric("Unique Users", int(df["username"].nunique()) if "username" in df else 0)
col5.metric("Log Types", int(df["log_type"].nunique()) if "log_type" in df else 0)

st.divider()

st.subheader("Event Summary")
events = event_summary(df)
if not events.empty:
    st.dataframe(events, use_container_width=True)
    st.plotly_chart(px.bar(events.head(15), x="event_code", y="count", title="Top Event Types"), use_container_width=True)
else:
    st.info("No event codes found.")

st.subheader("Severity Summary")
sev = severity_summary(df)
if not sev.empty:
    st.dataframe(sev, use_container_width=True)
    st.plotly_chart(px.bar(sev, x="severity", y="count", title="Severity Distribution"), use_container_width=True)
else:
    st.info("No severity values found.")

st.subheader("Top Interfaces")
interfaces = top_interfaces(df)
if not interfaces.empty:
    st.dataframe(interfaces.head(20), use_container_width=True)
    st.plotly_chart(
        px.bar(interfaces.head(15), x="interface", y="count", title="Top Interfaces by Event Count"),
        use_container_width=True,
    )
else:
    st.info("No interface events found.")

st.subheader("User Activity")
users = top_users(df)
if not users.empty:
    st.dataframe(users, use_container_width=True)
    st.plotly_chart(px.bar(users, x="username", y="count", title="User Activity"), use_container_width=True)
else:
    st.info("No user activity found.")

st.subheader("Process Hog Statistics")
stats = process_hog_stats(df)
if not stats.empty:
    st.dataframe(stats.reset_index().rename(columns={"index": "metric", "processing_time_ms": "value"}), use_container_width=True)
else:
    st.info("No process hog timings found.")

st.divider()

st.subheader("Rule-Based Anomalies and Recommendations")
anomalies = detect_anomalies(df)
if anomalies.empty:
    st.success("No rule-based anomalies detected using current rules.")
else:
    st.dataframe(anomalies, use_container_width=True)
    issue_counts = anomalies["issue_type"].value_counts().reset_index()
    issue_counts.columns = ["issue_type", "count"]
    st.plotly_chart(px.bar(issue_counts, x="issue_type", y="count", title="Detected Rule-Based Anomaly Types"), use_container_width=True)

st.subheader("Machine Learning Anomaly Detection")
contamination = st.slider("Expected anomaly percentage", min_value=1, max_value=20, value=8) / 100
ml_anomalies = detect_ml_anomalies(df, contamination=contamination)
if ml_anomalies.empty:
    st.success("No ML anomalies detected.")
else:
    st.dataframe(ml_anomalies, use_container_width=True)

st.divider()
st.subheader("Statistical & multivariate analysis")
st.caption(
    "Generic pipeline stats: **univariate** summaries, **IQR / z-score** outlier counts, **categorical** top/rare, "
    "**correlation** heatmap, **PCA** (2D), **predictive-lite** = line volume per chunk + naive MA forecast."
)

uni = univariate_numeric_summary(df)
if not uni.empty:
    st.markdown("#### Univariate (numeric)")
    st.dataframe(uni, use_container_width=True)
    for col in ["line_length", "severity", "processing_time_ms"]:
        if col in df.columns and pd.to_numeric(df[col], errors="coerce").notna().any():
            st.plotly_chart(
                px.box(df, y=col, title=f"Box plot: {col}"),
                use_container_width=True,
            )
else:
    st.info("No numeric columns available for univariate summary.")

if "log_family" in df.columns:
    st.markdown("#### Categorical: log_family")
    st.dataframe(categorical_topk(df, "log_family", k=20), use_container_width=True)
    r = rare_categories(df, "log_family", max_count=2)
    if not r.empty:
        st.markdown("Rare `log_family` (≤2 lines)")
        st.dataframe(r, use_container_width=True)

if "log_type" in df.columns:
    st.markdown("#### Categorical: log_type")
    st.dataframe(categorical_topk(df, "log_type", k=20), use_container_width=True)

corr = correlation_numeric(df)
if not corr.empty and corr.shape[0] >= 2:
    st.markdown("#### Multivariate: correlation (numeric features)")
    st.plotly_chart(
        px.imshow(corr, text_auto=".2f", aspect="auto", title="Correlation matrix"),
        use_container_width=True,
    )
    if "line_length" in df.columns and "word_count" in df.columns:
        scatter_kw = dict(
           data_frame=df,
            x="line_length",
            y="word_count",
            title="Scatter: line_length vs word_count",
        )
        if "log_family" in df.columns:
            scatter_kw["color"] = "log_family"
        st.plotly_chart(px.scatter(**scatter_kw), use_container_width=True)
else:
    st.info("Need at least two numeric columns with enough rows for correlation.")

pc_coords, pc_var = pca_two_components(df)
if pc_coords is not None and pc_var is not None:
    st.markdown("#### Multivariate: PCA (first components)")
    st.caption(f"Explained variance ratio: {pc_var}")
    st.plotly_chart(px.scatter(pc_coords, x="PC1", y="PC2", title="PCA projection"), use_container_width=True)
else:
    st.info("PCA needs scikit-learn, ≥10 rows, and ≥2 numeric feature columns.")

chunks = chunk_line_volume(df)
if not chunks.empty:
    st.markdown("#### Predictive-lite: lines per chunk + moving average")
    st.dataframe(chunks.tail(15), use_container_width=True)
    st.plotly_chart(
        px.bar(chunks, x="chunk_index", y="line_count", title=f"Line count per chunk ({PREDICTIVE_CHUNK_LINES} lines/chunk)"),
        use_container_width=True,
    )
    last_ma = float(chunks["ma3"].iloc[-1])
    fc = forecast_naive_next_chunk(last_ma)
    st.metric(label=fc["method"], value=fc["predicted_next_chunk_lines"], help="Naive one-step forecast ≈ last 3-chunk MA of line counts.")

st.divider()
st.subheader("How to Use Results")
st.markdown(
    """
1. Check **Critical** and **High** rule-based anomalies first.
2. For interface flaps, inspect cable/SFP/remote peer and interface counters.
3. For MAC flaps, check L2 loops, STP, and port-channel configuration.
4. For config changes, verify user, source IP, change ticket, and configuration diff.
5. For process hogs, check CPU/process utilization and IOS-XE known issues.
6. Use **ML anomalies** as a second opinion. ML flags unusual combinations, not always confirmed faults.
"""
)
