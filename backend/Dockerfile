FROM python:3.12-slim@sha256:191083cdf6c7bda8c76158983163ead5d5cf7b77cf3033e805bb0f5296f51b4b

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1
WORKDIR /app

# Matilde's requirements must first be integrated; no substitute dependency set.
COPY requirements.txt requirements-storage.txt ./
RUN python -m pip install --no-cache-dir -r requirements.txt -r requirements-storage.txt \
    && python -m pip check \
    && groupadd --gid 10001 backend \
    && useradd --uid 10001 --gid 10001 --no-create-home backend

COPY app/ ./app/
COPY scripts/container_guard.py scripts/run_lifecycle_worker.py scripts/recover_audit.py ./scripts/
RUN python scripts/container_guard.py --source-only \
    && chmod -R a-w /app \
    && mkdir -p /var/lib/ssi-audit \
    && chown 10001:10001 /var/lib/ssi-audit \
    && chmod 700 /var/lib/ssi-audit

USER 10001:10001
EXPOSE 8000
ENTRYPOINT ["python", "scripts/container_guard.py"]
