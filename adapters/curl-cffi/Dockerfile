# syntax=docker/dockerfile:1

FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app \
    ADAPTER_BIND_ADDR=:8090

WORKDIR /app

COPY curl-cffi/requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt

COPY _shared/__init__.py _shared/py_runtime.py /app/_shared/
COPY curl-cffi/app.py /app/app.py

RUN useradd --create-home --shell /bin/sh adapter \
    && chown -R adapter:adapter /app

USER adapter
EXPOSE 8090

ENTRYPOINT ["python3", "/app/app.py"]
