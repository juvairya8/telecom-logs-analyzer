# Docker Desktop Demo: Upload log → Phase4 analysis → HTML report

This repository already has Phase4 analysis (`src/da_agent.py`).
This Docker demo runs that pipeline in an isolated container and generates:

- `data/reports/<input_stem>_phase4_result.json`
- `data/reports/<input_stem>_phase4_parsed.csv`
- `data/reports/<input_stem>_phase4_report.html`

## How to run (Docker Desktop)

### 1) Build + run via compose

```bash
docker compose up --build
```

The compose file sets an example input log via `LOG_INPUT_FILE`.
Outputs are written into `./data/reports` on your host (volume mount).

### 2) Use your own input file

- Copy your log into: `data/raw_logs/`
- Update `docker-compose.yml` environment `LOG_INPUT_FILE` to match the file name.
  - Example:
    - `data/raw_logs/10.1.3.17 - Recent switch logs.txt`

Then rerun:

```bash
docker compose up --build
```

## Manual CLI (inside container)

```bash
docker run --rm -v %cd%/data:/app/data telecom-log-analyzer \
  --input "data/raw_logs/10.1.1.16 Switch logs.txt" \
  --output-dir data/reports
```

## Open the report

- Browse to: `data/reports/<...>_phase4_report.html` in your browser.

