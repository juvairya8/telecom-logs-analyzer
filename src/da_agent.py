"""Phase 4 Data Analyzer Agent.

This layer routes log files, calls the existing parser/analyzer/anomaly modules,
and returns one fixed JSON-style dictionary for dashboard/submission use.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List, Optional

import pandas as pd

from analyzer import event_summary, severity_summary, top_interfaces, top_users, process_hog_stats
from anomaly_detector import detect_anomalies
from error_handler import validate_input_file, validate_log_text
from ml_anomaly import detect_ml_anomalies
from parser import parse_file
from recommendations import get_recommendation
from router import route_log_text
from schema import error_response, success_response


def _safe_records(df: pd.DataFrame, limit: int = 50) -> List[Dict[str, Any]]:
    """Convert a DataFrame into JSON-safe records."""
    if df is None or df.empty:
        return []
    cleaned = df.head(limit).where(pd.notna(df.head(limit)), None)
    return cleaned.to_dict(orient="records")


def _series_to_dict(series: pd.Series) -> Dict[str, Any]:
    if series is None or series.empty:
        return {}
    return {str(k): (float(v) if isinstance(v, (int, float)) else v) for k, v in series.to_dict().items()}


def build_summary(df: pd.DataFrame) -> Dict[str, Any]:
    """Build a compact structured summary from existing analysis functions."""
    return {
        "total_rows": int(len(df)),
        "parsed_events": int(df["event_code"].notna().sum()) if "event_code" in df else 0,
        "unique_interfaces": int(df["interface"].nunique()) if "interface" in df else 0,
        "unique_users": int(df["username"].nunique()) if "username" in df else 0,
        "unique_log_types": int(df["log_type"].nunique()) if "log_type" in df else 0,
        "log_family_counts": {str(k): int(v) for k, v in df["log_family"].value_counts().items()}
        if "log_family" in df.columns
        else {},
        "event_summary_top_10": _safe_records(event_summary(df), limit=10),
        "severity_summary": _safe_records(severity_summary(df), limit=10),
        "top_interfaces_10": _safe_records(top_interfaces(df), limit=10),
        "top_users_10": _safe_records(top_users(df), limit=10),
        "process_hog_stats": _series_to_dict(process_hog_stats(df)),
    }


def build_recommendations(anomaly_records: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Return unique issue-level recommendations from anomaly output."""
    recommendations = []
    seen = set()
    for anomaly in anomaly_records:
        issue_type = anomaly.get("issue_type", "General Investigation")
        if issue_type in seen:
            continue
        seen.add(issue_type)
        recommendations.append(
            {
                "issue_type": issue_type,
                "recommended_action": anomaly.get("recommendation") or get_recommendation(issue_type),
            }
        )
    return recommendations


def run_da_agent(
    input_path: str,
    output_dir: Optional[str] = None,
    contamination: float = 0.08,
) -> Dict[str, Any]:
    """Run Phase 4 DA Agent on one log file and return fixed JSON output."""
    file_error = validate_input_file(input_path)
    if file_error:
        return file_error

    path = Path(input_path)
    log_text = path.read_text(encoding="utf-8", errors="ignore")

    text_error = validate_log_text(log_text)
    if text_error:
        return text_error

    route = route_log_text(log_text)

    try:
        df = parse_file(str(path), log_type=route["parser_type"])
        if df.empty:
            return error_response("Schema Error", "Parser returned zero structured rows", {"file_name": path.name})

        rule_anomalies_df = detect_anomalies(df)
        ml_anomalies_df = detect_ml_anomalies(df, contamination=contamination)

        rule_records = _safe_records(rule_anomalies_df, limit=100)
        ml_records = _safe_records(ml_anomalies_df, limit=50)

        for record in rule_records:
            record["detector"] = "rule_based"
        for record in ml_records:
            record["detector"] = "ml_isolation_forest"

        all_anomalies = rule_records + ml_records
        summary = build_summary(df)
        recommendations = build_recommendations(all_anomalies)

        output_files: Dict[str, str] = {}
        if output_dir:
            out_dir = Path(output_dir)
            out_dir.mkdir(parents=True, exist_ok=True)
            parsed_csv = out_dir / f"{path.stem}_phase4_parsed.csv"
            result_json = out_dir / f"{path.stem}_phase4_result.json"
            df.to_csv(parsed_csv, index=False)
            output_files["parsed_csv"] = str(parsed_csv)

            # result JSON path is added after response is built.
            output_files["result_json"] = str(result_json)

        response = success_response(
            log_type=route["log_type"],
            parser_type=route["parser_type"],
            summary=summary,
            anomalies=all_anomalies,
            recommendations=recommendations,
            output_files=output_files,
        )
        response["routing"] = route

        if output_dir and output_files.get("result_json"):
            Path(output_files["result_json"]).write_text(json.dumps(response, indent=2, default=str), encoding="utf-8")

        return response

    except Exception as exc:
        return error_response(
            "Processing Error",
            "DA Agent failed while parsing/analyzing the log file",
            {"exception": str(exc), "file_name": path.name, "route": route},
        )


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser(description="Run Phase 4 Data Analyzer Agent")
    parser.add_argument("input_path", help="Path to .txt or .log file")
    parser.add_argument("--output-dir", default="data/phase4_outputs", help="Directory for JSON/CSV outputs")
    parser.add_argument("--contamination", type=float, default=0.08, help="Expected ML anomaly ratio")
    args = parser.parse_args()

    result = run_da_agent(args.input_path, output_dir=args.output_dir, contamination=args.contamination)
    print(json.dumps(result, indent=2, default=str))
