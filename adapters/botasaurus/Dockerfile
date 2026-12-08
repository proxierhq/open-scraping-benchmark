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
    chromium \
    nodejs \
    npm \
    fonts-liberation \
    && rm -rf /var/lib/apt/lists/*

COPY botasaurus/requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt

COPY _shared/__init__.py _shared/py_runtime.py _shared/entrypoint-xvfb.sh /app/_shared/
COPY botasaurus/app.py /app/app.py

RUN chmod +x /app/_shared/entrypoint-xvfb.sh \
    && useradd --create-home --shell /bin/sh adapter \
    && chown -R adapter:adapter /app \
       /usr/local/lib/python3.12/site-packages/javascript* \
       /usr/local/lib/python3.12/site-packages/botasaurus*

USER adapter
RUN python3 -c "import os, botasaurus_proxy_authentication as bpa; bpa.getchain(); os._exit(0)"
EXPOSE 8090

ENTRYPOINT ["/app/_shared/entrypoint-xvfb.sh", "python3", "/app/app.py"]
