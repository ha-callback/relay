# Callback push relay. One image for x86 servers and Raspberry Pis:
# linux/amd64, linux/arm64 (64-bit Raspberry Pi OS) and linux/arm/v7
# (32-bit Raspberry Pi OS). CI publishes it to ghcr.io/ha-callback/relay.

FROM python:3.13-slim AS build
# 32-bit ARM has no ready-made cffi wheel: compile it there (C only).
RUN if [ "$(dpkg --print-architecture)" = "armhf" ]; then \
        apt-get update && apt-get install -y --no-install-recommends gcc libc6-dev libffi-dev \
        && rm -rf /var/lib/apt/lists/*; \
    fi
COPY requirements.txt .
RUN python -m venv /venv && /venv/bin/pip install --no-cache-dir -r requirements.txt

FROM python:3.13-slim
WORKDIR /app
# armhf's compiled cffi links against libffi.
RUN if [ "$(dpkg --print-architecture)" = "armhf" ]; then \
        apt-get update && apt-get install -y --no-install-recommends libffi8 \
        && rm -rf /var/lib/apt/lists/*; \
    fi
COPY --from=build /venv /venv
COPY relay.py .
# Shown on the stats page; the workflows pass them (git describe, commit).
ARG RELAY_VERSION="" RELAY_COMMIT=""
ENV RELAY_VERSION=$RELAY_VERSION RELAY_COMMIT=$RELAY_COMMIT
ENV PATH=/venv/bin:$PATH \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PORT=8080
# Not root, with a read-only filesystem. The only thing it writes is the
# optional stats database (STATS_DB), on a volume.
USER 65532:65532
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["python", "-c", "import os, urllib.request; urllib.request.urlopen(f\"http://127.0.0.1:{os.environ.get('PORT', '8080')}/healthz\", timeout=4)"]
CMD ["python", "relay.py"]
