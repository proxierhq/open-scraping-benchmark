# syntax=docker/dockerfile:1

FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app \
    PLAYWRIGHT_BROWSERS_PATH=/ms-playwright \
    OPENBLAS_NUM_THREADS=2 \
    OMP_NUM_THREADS=2 \
    MKL_NUM_THREADS=2 \
    NUMEXPR_NUM_THREADS=2 \
    RAYON_NUM_THREADS=2 \
    CRAWL4AI_NO_CLOUD_NOTICE=1 \
    ADAPTER_BIND_ADDR=:8090

WORKDIR /app

# Install virtual display + Chromium runtime libraries.
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    fonts-liberation \
    libatomic1 \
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
    xvfb \
    xauth \
    && rm -rf /var/lib/apt/lists/*

COPY crawl4ai/requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt \
    && crawl4ai-setup \
    && patchright install chromium \
    && rm -rf /var/lib/apt/lists/*

COPY _shared/__init__.py _shared/py_runtime.py _shared/entrypoint-xvfb.sh /app/_shared/
COPY crawl4ai/app.py /app/app.py

RUN chmod +x /app/_shared/entrypoint-xvfb.sh \
    && useradd --create-home --shell /bin/sh adapter \
    && chown -R adapter:adapter /app /ms-playwright

USER adapter
EXPOSE 8090

ENTRYPOINT ["/app/_shared/entrypoint-xvfb.sh", "python3", "/app/app.py"]
