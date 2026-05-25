import re
import sys
from pathlib import Path
from datetime import datetime
import pandas as pd

# ==================== REGEX PATTERNS ====================
SYSLOG_RE = re.compile(r"%(?P<facility>[A-Z0-9_]+)-(?P<severity>\d)-(?P<mnemonic>[A-Z0-9_]+):\s*(?P<message>.*)")
TIMESTAMP_RE = re.compile(r"\*?(?P<month>Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})")

DEVICE_IP_RE   = re.compile(r"\b(?P<ip>\d{1,3}(?:\.\d{1,3}){3})\b")
INTERFACE_RE   = re.compile(r"Interface\s+(?P<interface>[A-Za-z]+[A-Za-z0-9/-]+|Port-channel\d+|Vlan\d+)")
STATE_RE       = re.compile(r"changed state to\s+(?P<state>up|down|administratively down)", re.IGNORECASE)
USER_RE        = re.compile(r"\[user:\s*(?P<user>[^\]]+)\]|user\s+(?P<user2>[A-Za-z0-9_.-]+)")
SOURCE_IP_RE   = re.compile(r"\[Source:\s*(?P<src>\d{1,3}(?:\.\d{1,3}){3})\]|\((?P<src2>\d{1,3}(?:\.\d{1,3}){3})\)")
VLAN_RE        = re.compile(r"vlan\s+(?P<vlan>\d+)", re.IGNORECASE)
MAC_RE         = re.compile(r"Host\s+(?P<mac>[0-9a-fA-F]{4}\.[0-9a-fA-F]{4}\.[0-9a-fA-F]{4})")
PROCESS_TIME_RE = re.compile(r"has taken\s+(?P<ms>\d+)\s+msec", re.IGNORECASE)

ADB_RE = re.compile(
    r"(?P<date>\d{2}-\d{2})\s+(?P<time>\d{2}:\d{2}:\d{2}\.\d+)\s+"
    r"(?P<pid>\d+)\s+(?P<tid>\d+)\s+(?P<level>[VDIWEF])\s+"
    r"(?P<tag>[^:]+):\s*(?P<message>.*)"
)
ADB_SIMPLE_RE = re.compile(r"(?P<level>[VDIWEF])/(?P<tag>[^\(]+)\(\s*(?P<pid>\d+)\):\s*(?P<message>.*)")

LEVEL_TO_SEVERITY = {
    "V": 7, "D": 7, "I": 6, "W": 4, "E": 3, "F": 2,
}

MONTHS = ["Jan", "Feb", "Mar", "Apr", "May", "Jun",
          "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]


# ==================== AVERAGE YEAR ====================
def get_average_year(input_path: str) -> int:
    """Scan full file and return average of all 4-digit years found (2000-2099)."""
    years = []
    year_pattern = re.compile(r'\b(20\d{2})\b')
    try:
        with open(input_path, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                years.extend(int(y) for y in year_pattern.findall(line))
    except Exception:
        pass
    return round(sum(years) / len(years)) if years else datetime.now().year


# ==================== HELPERS ====================
def first_match(pattern, text, group):
    m = pattern.search(text)
    return m.groupdict().get(group) if m else None


def guess_parsed_hour(line: str):
    m = TIMESTAMP_RE.search(line)
    if m:
        try:
            return int(m.group("time").split(":")[0]) % 24
        except Exception:
            pass
    return None


def empty_row(line: str) -> dict:
    return {
        "log_type":           None,
        "log_family":         None,
        "parsed_hour":        None,
        "time":               None,
        "device_ip":          None,
        "facility":           None,
        "severity":           None,
        "mnemonic":           None,
        "event_code":         None,
        "interface":          None,
        "state":              None,
        "username":           None,
        "source_ip":          None,
        "vlan":               None,
        "mac_address":        None,
        "processing_time_ms": None,
        "adb_pid":            None,
        "adb_tid":            None,
        "adb_level":          None,
        "adb_tag":            None,
        "message":            None,
        "raw_line":           line.rstrip("\n"),
        "line_length":        None,
        "digit_ratio":        None,
        "word_count":         None,
    }


def enrich_universal_features(row: dict, line: str) -> dict:
    s = line.rstrip("\n")
    n = len(s)
    row["line_length"] = n
    row["word_count"]  = len(s.split()) if n else 0
    row["digit_ratio"] = (sum(1 for c in s if c.isdigit()) / n) if n else 0.0
    row["parsed_hour"] = guess_parsed_hour(line)
    return row


def assign_log_family(row: dict) -> dict:
    lt = row.get("log_type")
    if lt == "cisco_syslog":
        row["log_family"] = "cisco" if row.get("facility") else "cisco_partial"
    elif lt == "adb_logcat":
        row["log_family"] = "system_guess"
    else:
        row["log_family"] = "unknown"
    return row


# ==================== PARSERS ====================
def parse_generic_line(line: str) -> dict:
    row = empty_row(line)
    row["log_type"] = "generic_text"
    row["message"]  = line.strip()
    return row


def parse_cisco_line(line: str, avg_year: int) -> dict:
    row = empty_row(line)
    row["log_type"] = "cisco_syslog"

    # --- Timestamp ---
    ts = TIMESTAMP_RE.search(line)
    if ts:
        try:
            month_num = MONTHS.index(ts.group("month")) + 1
            day       = int(ts.group("day"))
            time_str  = ts.group("time")
            row["time"]        = f"{avg_year}-{month_num:02d}-{day:02d} {time_str}"
            row["parsed_hour"] = int(time_str.split(":")[0])
        except Exception:
            pass

    # Fallback: use avg_year so year is always present
    if not row["time"]:
        row["time"] = f"{avg_year}-01-01 00:00:00"

    # --- Syslog fields ---
    syslog = SYSLOG_RE.search(line)
    if syslog:
        row["facility"]   = syslog.group("facility")
        row["severity"]   = int(syslog.group("severity"))
        row["mnemonic"]   = syslog.group("mnemonic")
        row["message"]    = syslog.group("message")
        row["event_code"] = f"{row['facility']}-{row['severity']}-{row['mnemonic']}"
    else:
        row["message"] = line.strip()

    # --- Other fields ---
    device_ips = DEVICE_IP_RE.findall(line)
    row["device_ip"]          = device_ips[0] if device_ips else None
    row["interface"]          = first_match(INTERFACE_RE, line, "interface")
    row["state"]              = first_match(STATE_RE, line, "state")
    row["vlan"]               = first_match(VLAN_RE, line, "vlan")
    row["mac_address"]        = first_match(MAC_RE, line, "mac")

    pt = first_match(PROCESS_TIME_RE, line, "ms")
    row["processing_time_ms"] = int(pt) if pt else None

    if user_m := USER_RE.search(line):
        row["username"] = user_m.groupdict().get("user") or user_m.groupdict().get("user2")

    if src_m := SOURCE_IP_RE.search(line):
        row["source_ip"] = src_m.groupdict().get("src") or src_m.groupdict().get("src2")

    return row


def parse_adb_line(line: str) -> dict:
    row = empty_row(line)
    row["log_type"] = "adb_logcat"

    match = ADB_RE.search(line) or ADB_SIMPLE_RE.search(line)
    if not match:
        row["message"] = line.strip()
        return row

    data = match.groupdict()
    row["time"]      = f"{data.get('date', '')} {data.get('time', '')}".strip()
    row["adb_pid"]   = int(data["pid"]) if data.get("pid") else None
    row["adb_tid"]   = int(data["tid"]) if data.get("tid") else None
    row["adb_level"] = data.get("level")
    row["adb_tag"]   = (data.get("tag") or "").strip()
    row["severity"]  = LEVEL_TO_SEVERITY.get(row["adb_level"])
    row["facility"]  = "ADB"
    row["mnemonic"]  = row["adb_tag"]
    row["event_code"] = f"ADB-{row['adb_level']}-{row['adb_tag']}"
    row["message"]   = data.get("message")
    return row


# ==================== ROUTER ====================
def detect_log_type(line: str) -> str:
    if ADB_RE.search(line) or ADB_SIMPLE_RE.search(line):
        return "adb"
    if SYSLOG_RE.search(line):
        return "cisco"
    return "generic"


def parse_line(line: str, log_type: str = "auto", avg_year: int = None) -> dict:
    lt = detect_log_type(line) if log_type == "auto" else log_type

    if lt == "adb":
        row = parse_adb_line(line)
    elif lt == "cisco":
        row = parse_cisco_line(line, avg_year or datetime.now().year)
    else:
        row = parse_generic_line(line)

    row = enrich_universal_features(row, line)
    return assign_log_family(row)


# ==================== FILE ENTRY POINT ====================
def parse_file(input_path: str, log_type: str = "auto") -> pd.DataFrame:
    avg_year = get_average_year(input_path)
    print(f"📅 Using Average Year: {avg_year}")

    rows = []
    with open(input_path, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            if line.strip():
                rows.append(parse_line(line, log_type=log_type, avg_year=avg_year))

    return pd.DataFrame(rows)


# ==================== CLI ====================
def main():
    if len(sys.argv) < 3:
        print("Usage: python parser.py <input_log_file> <output_csv> [auto|cisco|adb|generic]")
        sys.exit(1)

    input_path  = sys.argv[1]
    output_path = sys.argv[2]
    log_type    = sys.argv[3] if len(sys.argv) > 3 else "auto"

    Path(output_path).parent.mkdir(parents=True, exist_ok=True)

    df = parse_file(input_path, log_type=log_type)

    for col in ["raw_timestamp", "raw_time"]:
        if col in df.columns:
            df = df.drop(columns=[col])

    df.to_csv(output_path, index=False)
    print(f"✅ Parsed {len(df)} lines → {output_path}")


if __name__ == "__main__":
    main()