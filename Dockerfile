FROM python:3.11-slim

# Avoid python buffering
ENV PYTHONUNBUFFERED=1

WORKDIR /app

# System deps (optional; keep minimal)
RUN pip install --no-cache-dir --upgrade pip

# Copy app source
COPY requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt

COPY . /app

# Default entrypoint does report generation (CLI)
# Override command in docker run/compose.
ENTRYPOINT ["python", "-u", "src/run_report.py"]

