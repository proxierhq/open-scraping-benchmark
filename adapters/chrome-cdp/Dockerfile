# syntax=docker/dockerfile:1

FROM python:3.12-slim

ARG CHROMIUM_VERSION=158.0.8127.107

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app \
    CHROMIUM_BIN=/opt/chrome-linux64/chrome \
    ADAPTER_BIND_ADDR=:8090

WORKDIR /app

# Install Xvfb and Chrome for Testing Linux runtime libraries, then download the
# exact pinned Chrome for Testing binary archive (never a floating apt package).
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    curl \
    unzip \
    xvfb \
    xauth \
    fonts-liberation \
    libasound2 \
    libatk-bridge2.0-0 \
    libatk1.0-0 \
    libatspi2.0-0 \
    libcairo2 \
    libcups2 \
    libdbus-1-3 \
    libdrm2 \
    libgbm1 \
    libglib2.0-0 \
    libgtk-3-0 \
    libnspr4 \
    libnss3 \
    libpango-1.0-0 \
    libpangocairo-1.0-0 \
    libx11-6 \
    libx11-xcb1 \
    libxcb1 \
    libxcomposite1 \
    libxdamage1 \
    libxext6 \
    libxfixes3 \
    libxkbcommon0 \
    libxrandr2 \
    && curl -fsSL "https://storage.googleapis.com/chrome-for-testing-public/${CHROMIUM_VERSION}/linux64/chrome-linux64.zip" -o /tmp/chrome-linux64.zip \
    && unzip -q /tmp/chrome-linux64.zip -d /opt \
    && rm -f /tmp/chrome-linux64.zip \
    && chmod -R a+rX /opt/chrome-linux64 \
    && chmod +x /opt/chrome-linux64/chrome \
    && rm -rf /var/lib/apt/lists/*

COPY chrome-cdp/requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt

COPY _shared/__init__.py _shared/py_runtime.py _shared/entrypoint-xvfb.sh /app/_shared/
COPY chrome-cdp/app.py /app/app.py

RUN chmod +x /app/_shared/entrypoint-xvfb.sh \
    && useradd --create-home --shell /bin/sh adapter \
    && chown -R adapter:adapter /app

USER adapter
EXPOSE 8090

ENTRYPOINT ["/app/_shared/entrypoint-xvfb.sh", "python3", "/app/app.py"]
