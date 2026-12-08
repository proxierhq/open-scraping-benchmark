# syntax=docker/dockerfile:1

FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app \
    CLOAKBROWSER_AUTO_UPDATE=false \
    ADAPTER_BIND_ADDR=:8090

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends \
    xvfb \
    xauth \
    libatomic1 \
    && rm -rf /var/lib/apt/lists/*

# Strictly pinned to cloakbrowser==0.6.5 (last keyless release; MIT wrapper,
# proprietary Chromium binary under CloakBrowser Binary License v1.3).
# Listed solely as a build-time dependency per the Dependency Listing clause;
# never publish or redistribute prebuilt CloakBrowser container images.
COPY cloakbrowser/requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt \
    && playwright install-deps chromium \
    && rm -rf /var/lib/apt/lists/*

COPY _shared/__init__.py _shared/py_runtime.py _shared/entrypoint-xvfb.sh /app/_shared/
COPY cloakbrowser/app.py /app/app.py

RUN chmod +x /app/_shared/entrypoint-xvfb.sh \
    && useradd --create-home --shell /bin/sh adapter \
    && chown -R adapter:adapter /app

USER adapter
RUN python3 -c "from cloakbrowser.config import get_chromium_version; from cloakbrowser.download import ensure_binary; ensure_binary(browser_version=get_chromium_version())" \
    && python3 -c "from cloakbrowser.geoip import _ensure_geoip_db; db = _ensure_geoip_db(); assert db is not None, 'GeoIP DB download failed'"

EXPOSE 8090

ENTRYPOINT ["/app/_shared/entrypoint-xvfb.sh", "python3", "/app/app.py"]
