# syntax=docker/dockerfile:1

FROM node:22-bookworm-slim

ARG LIGHTPANDA_VERSION=1.0.7
ARG LIGHTPANDA_RELEASE_URL=https://github.com/lightpanda-io/browser/releases/download/${LIGHTPANDA_VERSION}/lightpanda-x86_64-linux

ENV NODE_ENV=production \
    LIGHTPANDA_VERSION=${LIGHTPANDA_VERSION} \
    LIGHTPANDA_BIN=/usr/local/bin/lightpanda \
    LIGHTPANDA_DISABLE_TELEMETRY=true \
    ADAPTER_BIND_ADDR=:8090

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    curl \
    && curl -fsSL "${LIGHTPANDA_RELEASE_URL}" -o /usr/local/bin/lightpanda \
    && chmod +x /usr/local/bin/lightpanda \
    && apt-get purge -y --auto-remove curl \
    && rm -rf /var/lib/apt/lists/*

COPY lightpanda/package.json /app/package.json
RUN npm install --omit=dev

COPY _shared/node_runtime.mjs /app/_shared/node_runtime.mjs
COPY lightpanda/app.mjs /app/lightpanda/app.mjs

RUN chown -R node:node /app

USER node
EXPOSE 8090

ENTRYPOINT ["node", "/app/lightpanda/app.mjs"]
