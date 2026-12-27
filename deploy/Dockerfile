# Hardened non-root multi-stage Dockerfile for LLM-Suicune-CLI (core & ml targets)
FROM python:3.12-slim AS base
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    HF_HUB_OFFLINE=1 \
    TRANSFORMERS_OFFLINE=1
WORKDIR /app
RUN addgroup --system --gid 10001 suicune && \
    adduser --system --uid 10001 --ingroup suicune --home /app suicune
COPY pyproject.toml README.md LICENSE MANIFEST.sha256 ./
COPY suicune_cli ./suicune_cli
COPY catalogs ./catalogs
COPY migrations ./migrations

FROM base AS core
RUN pip install --no-cache-dir -e ".[server,yaml]"
USER 10001:10001
EXPOSE 8089
CMD ["python", "-m", "suicune_cli", "guard", "--serve-loopback", "--allow-non-loopback", "--host", "0.0.0.0", "--port", "8089"]

FROM base AS ml
RUN pip install --no-cache-dir -e ".[server,yaml,ml,vault-encrypted]"
USER 10001:10001
EXPOSE 8089
CMD ["python", "-m", "suicune_cli", "guard", "--serve-loopback", "--allow-non-loopback", "--host", "0.0.0.0", "--port", "8089"]
