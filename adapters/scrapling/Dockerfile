# syntax=docker/dockerfile:1

FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app \
    PLAYWRIGHT_BROWSERS_PATH=/ms-playwright \
    ADAPTER_BIND_ADDR=:8090

WORKDIR /app

COPY scrapling/requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt \
    && scrapling install \
    && rm -rf /var/lib/apt/lists/*

COPY _shared/__init__.py _shared/py_runtime.py /app/_shared/
COPY scrapling/app.py /app/app.py

RUN useradd --create-home --shell /bin/sh adapter \
    && chown -R adapter:adapter /app /ms-playwright

USER adapter
EXPOSE 8090

ENTRYPOINT ["python3", "/app/app.py"]
