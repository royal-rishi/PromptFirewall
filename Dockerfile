# PromptFirewall — minimal, non-root production image.
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PF_HOST=0.0.0.0 \
    PF_PORT=8000 \
    PF_DB=/app/data/promptfirewall.sqlite3

WORKDIR /app

# Dependencies first for layer caching.
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

# Application code and runtime assets. Only the two data files the
# app reads are copied — never a local SQLite database (AUD-27).
COPY app ./app
COPY web ./web
COPY config ./config
COPY data/evaluation_dataset.jsonl data/sample_prompts.json ./data/
COPY scripts ./scripts

# Run as an unprivileged user; only the data volume is writable.
RUN useradd --create-home --uid 10001 promptfirewall \
    && mkdir -p /app/data \
    && chown -R promptfirewall:promptfirewall /app/data
USER promptfirewall

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/api/health', timeout=3)"

# Binds via PF_HOST/PF_PORT settings (AUD-11).
CMD ["python", "-m", "app.main"]
