# syntax=docker/dockerfile:1

FROM rust:1.98-bookworm AS builder

RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    clang \
    cmake \
    libclang-dev \
    perl \
    pkg-config \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src

COPY wreq/Cargo.toml wreq/Cargo.lock wreq/build.rs ./
COPY wreq/src ./src

RUN cargo build --release --locked

FROM debian:bookworm-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --create-home --shell /bin/bash adapter

COPY --from=builder /src/target/release/wreq-adapter /usr/local/bin/wreq-adapter

ENV ADAPTER_BIND_ADDR=:8090
EXPOSE 8090

USER adapter

ENTRYPOINT ["/usr/local/bin/wreq-adapter"]
