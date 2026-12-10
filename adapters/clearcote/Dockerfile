# syntax=docker/dockerfile:1

FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app \
    CLEARCOTE_CACHE=/opt/clearcote \
    ADAPTER_BIND_ADDR=:8090

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends \
    xvfb \
    xauth \
    xz-utils \
    ca-certificates \
    libatomic1 \
    fontconfig \
    fonts-liberation \
    && rm -rf /var/lib/apt/lists/*

COPY clearcote/requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt \
    && playwright install-deps chromium \
    && rm -rf /var/lib/apt/lists/*

COPY _shared/__init__.py _shared/py_runtime.py _shared/entrypoint-xvfb.sh /app/_shared/
COPY clearcote/app.py /app/app.py

RUN chmod +x /app/_shared/entrypoint-xvfb.sh \
    && useradd --create-home --shell /bin/sh adapter \
    && mkdir -p /opt/clearcote \
    && chown -R adapter:adapter /app /opt/clearcote

USER adapter
RUN python3 -c "from clearcote import download; print(download())" \
    && python3 -c "from clearcote.geoip import _ensure_mmdb; _ensure_mmdb(False)"
EXPOSE 8090

ENTRYPOINT ["/app/_shared/entrypoint-xvfb.sh", "python3", "/app/app.py"]
