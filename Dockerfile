# Vulnaware — shared image for app and worker containers.
# Both entrypoints run this same image; they differ only by the CMD
# set in docker-compose.yml (one image = guaranteed version parity).
#
# Python 3.13 (exact patch pinned at build time via ARG).

ARG PYTHON_VERSION=3.13.14
FROM python:${PYTHON_VERSION}-slim

# --- build args / labels ------------------------------------------------ #
ARG BUILD_DATE
ARG GIT_COMMIT
LABEL org.opencontainers.image.title="vulnaware" \
      org.opencontainers.image.description="Vulnerability Prioritisation & Awareness Engine" \
      org.opencontainers.image.created="${BUILD_DATE}" \
      org.opencontainers.image.revision="${GIT_COMMIT}"

# --- environment -------------------------------------------------------- #
# PYTHONDONTWRITEBYTECODE: no .pyc clutter in the image.
ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PSYCOPG_IMPL=binary

WORKDIR /app

# --- dependencies first (better layer cache) --------------------------- #
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# --- application code -------------------------------------------------- #
COPY vulnaware/ ./vulnaware/
COPY run_config.py alembic.ini ./

# --- non-root user ----------------------------------------------------- #
# vulnaware/vuln_feeds is where feed downloads land (VulnCheck API,
# HuggingFace) — bind-mounted by docker-compose.
RUN useradd --create-home --uid 1000 --shell /bin/bash vulnaware \
    && mkdir -p /data/import /run/secrets \
    && chown -R vulnaware:vulnaware /app /data /run/secrets

USER vulnaware

# Default: start the configuration console (useful for one-off setup runs).
# docker-compose overrides this per service.
CMD ["python", "run_config.py"]
