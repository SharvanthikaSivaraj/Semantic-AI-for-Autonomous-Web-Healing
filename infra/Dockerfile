FROM python:3.12-slim AS base

WORKDIR /app
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

RUN addgroup --system appgroup && adduser --system --ingroup appgroup appuser \
    && mkdir -p /data && chown appuser:appgroup /data
# Named volumes mounted at /data inherit this ownership, so the non-root user can write there
# even when the container root filesystem is read-only.
VOLUME ["/data"]

COPY requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir -r /tmp/requirements.txt && rm -f /tmp/requirements.txt

COPY agent /app/agent
COPY pyproject.toml /app/pyproject.toml
RUN pip install --no-cache-dir --no-deps -e /app

# --- Target: demo_app ---
FROM base AS demo
COPY demo_app /app/demo_app
USER appuser
CMD ["uvicorn", "demo_app.main:app", "--host", "0.0.0.0", "--port", "8000"]

# --- Target: service ---
FROM base AS service
COPY service /app/service
USER appuser
CMD ["uvicorn", "service.main:app", "--host", "0.0.0.0", "--port", "8100"]

# --- Target: dashboard ---
FROM base AS dashboard
COPY dashboard /app/dashboard
USER appuser
CMD ["streamlit", "run", "dashboard/app.py", "--server.address=0.0.0.0", "--server.port=8501", "--server.headless=true"]

# --- Target: runner ---
FROM base AS runner
USER 65534:65534
WORKDIR /work
