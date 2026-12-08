# syntax=docker/dockerfile:1

FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app \
    INVISIBLE_PLAYWRIGHT_CACHE_DIR=/opt/invisible-playwright \
    ADAPTER_BIND_ADDR=:8090

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    fonts-liberation \
    xvfb \
    xauth \
    libatomic1 \
    libasound2 \
    libatk1.0-0 \
    libatk-bridge2.0-0 \
    libcairo2 \
    libcups2 \
    libdbus-1-3 \
    libdbus-glib-1-2 \
    libdrm2 \
    libgbm1 \
    libglib2.0-0 \
    libgtk-3-0 \
    libnspr4 \
    libnss3 \
    libpango-1.0-0 \
    libx11-6 \
    libx11-xcb1 \
    libxcb1 \
    libxcomposite1 \
    libxdamage1 \
    libxext6 \
    libxfixes3 \
    libxrandr2 \
    libxt6 \
    && rm -rf /var/lib/apt/lists/*

COPY invisible-playwright/requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt

COPY _shared/__init__.py _shared/py_runtime.py /app/_shared/
COPY invisible-playwright/app.py /app/app.py

RUN useradd --create-home --shell /bin/sh adapter \
    && mkdir -p /opt/invisible-playwright \
    && chown -R adapter:adapter /app /opt/invisible-playwright

USER adapter
RUN python3 -m invisible_playwright fetch \
    && python3 -c "from invisible_core._geoip_db import ensure_geoip_mmdb; ensure_geoip_mmdb()"

EXPOSE 8090

ENTRYPOINT ["python3", "/app/app.py"]
