FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    BIND=0.0.0.0 \
    PORT=8787

WORKDIR /app

# Install Python dependencies first for better layer caching
COPY backend/requirements.txt backend/requirements.txt
RUN pip install --no-cache-dir -r backend/requirements.txt

# Copy application code (runtime data stays in /app/backend/data volume)
COPY index.html onboarding.html LICENSE LICENSE-COMMERCIAL.md NOTICE README.md ./
COPY frontend ./frontend
COPY backend ./backend

# Run as a non-root user with a writable data directory
RUN useradd --create-home --shell /bin/sh forewarn \
    && mkdir -p /app/backend/data \
    && chown -R forewarn:forewarn /app

USER forewarn

VOLUME ["/app/backend/data"]
EXPOSE 8787

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8787/api/health', timeout=3)" || exit 1

CMD ["python", "backend/run.py"]
