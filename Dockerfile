FROM python:3.12-slim AS base
ENV PYTHONUNBUFFERED=1 DATA_DIR=/app/data
WORKDIR /app
RUN groupadd -g 10001 siem && useradd -m -u 10001 -g siem siem \
    && mkdir -p /app/data && chown siem:siem /app/data
COPY requirements.txt .
RUN pip install --no-cache-dir --retries 5 -r requirements.txt
COPY --chown=siem:siem . .
FROM base AS test
RUN pip install --no-cache-dir -r requirements-dev.txt
USER siem
RUN python -m pytest -q -p no:cacheprovider
FROM base AS runtime
USER siem
EXPOSE 5000
HEALTHCHECK --interval=30s --timeout=5s --start-period=15s CMD ["python", "-c", "import urllib.request; urllib.request.urlopen('http://127.0.0.1:5000/health',timeout=3)"]
CMD ["gunicorn", "--workers", "1", "--threads", "4", "--bind", "0.0.0.0:5000", "app_groq:create_app()"]
