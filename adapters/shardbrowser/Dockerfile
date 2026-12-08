# syntax=docker/dockerfile:1

FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app \
    ADAPTER_BIND_ADDR=:8090

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends \
    xvfb \
    xauth \
    unzip \
    libatomic1 \
    ca-certificates \
    libnss3 \
    libatk1.0-0 \
    libatk-bridge2.0-0 \
    libcups2 \
    libdrm2 \
    libxkbcommon0 \
    libxcomposite1 \
    libxdamage1 \
    libxfixes3 \
    libxrandr2 \
    libgbm1 \
    libasound2 \
    libpangocairo-1.0-0 \
    libpango-1.0-0 \
    fonts-liberation \
    && rm -rf /var/lib/apt/lists/*

# ShardBrowser uses an MIT launcher with a closed-source Chromium binary fetched
# from upstream at build/runtime. Never publish or redistribute prebuilt images.
COPY shardbrowser/requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt

COPY _shared/__init__.py _shared/py_runtime.py _shared/entrypoint-xvfb.sh /app/_shared/
COPY shardbrowser/app.py /app/app.py

RUN chmod +x /app/_shared/entrypoint-xvfb.sh \
    && useradd --create-home --shell /bin/sh adapter \
    && chown -R adapter:adapter /app

USER adapter
RUN python3 -c "from shardx import ShardX; ShardX().runtime.install()"
EXPOSE 8090

ENTRYPOINT ["/app/_shared/entrypoint-xvfb.sh", "python3", "/app/app.py"]
