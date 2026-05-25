"""Run Phase 4 analysis + generate an HTML report.

Demo (CLI, Docker friendly):
  python src/run_report.py --input data/raw_logs/<file>.txt --output-dir data/reports

This uses existing Phase 4 pipeline (router -> parser -> analyzer -> anomalies -> recommendations)
then writes:
  - *_phase4_result.json
  - *_phase4_parsed.csv
  - *_report.html
"""

from __future__ import annotations

import argparse
from pathlib import Path
from typing import Any, Dict, Optional

from da_agent import run_da_agent
from report_generator import generate_html_report


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate Phase 4 HTML report from one input log file")
    parser.add_argument("--input", required=True, help="Path to input .txt/.log file")
    parser.add_argument("--output-dir", default="data/reports", help="Directory for report/json/csv outputs")
    parser.add_argument("--contamination", type=float, default=0.08, help="Expected ML anomaly ratio")
    args = parser.parse_args()

    input_path = Path(args.input)
    out_dir = Path(args.output_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    phase4_result: Dict[str, Any] = run_da_agent(
        str(input_path),
        output_dir=str(out_dir),
        contamination=args.contamination,
    )

    # Report naming
    stem = input_path.stem
    report_path = out_dir / f"{stem}_phase4_report.html"

    generate_html_report(
        phase4_result,
        report_path,
        input_file_label=input_path.name,
    )

    # Print useful output for demo
    print("=== Phase 4 Status ===")
    print(phase4_result.get("status"))
    print("=== Report Generated ===")
    print(str(report_path))
    print("=== Output Files ===")
    for k, v in (phase4_result.get("output_files") or {}).items():
        print(f"- {k}: {v}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())

