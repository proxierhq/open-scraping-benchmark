# syntax=docker/dockerfile:1

FROM python:3.12-slim

ARG OBSCURA_VERSION=v0.2.9
ARG OBSCURA_RELEASE_URL=https://github.com/h4ckf0r0day/obscura/releases/download/${OBSCURA_VERSION}/obscura-x86_64-linux-stealth.tar.gz

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app \
    OBSCURA_VERSION=${OBSCURA_VERSION} \
    OBSCURA_BIN=/usr/local/bin/obscura \
    ADAPTER_BIND_ADDR=:8090

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    curl \
    && mkdir -p /tmp/obscura \
    && curl -fsSL "${OBSCURA_RELEASE_URL}" -o /tmp/obscura.tar.gz \
    && tar -xzf /tmp/obscura.tar.gz -C /tmp/obscura \
    && find /tmp/obscura -type f -name obscura -exec mv {} /usr/local/bin/obscura \; \
    && chmod +x /usr/local/bin/obscura \
    && rm -rf /tmp/obscura /tmp/obscura.tar.gz \
    && apt-get purge -y --auto-remove curl \
    && rm -rf /var/lib/apt/lists/*

COPY obscura/requirements.txt /app/requirements.txt
COPY _shared/__init__.py _shared/py_runtime.py /app/_shared/
COPY obscura/app.py /app/app.py

RUN useradd --create-home --shell /bin/sh adapter \
    && chown -R adapter:adapter /app

USER adapter
EXPOSE 8090

ENTRYPOINT ["python3", "/app/app.py"]
