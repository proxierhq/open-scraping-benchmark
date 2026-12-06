# syntax=docker/dockerfile:1

FROM lightpanda/browser:latest AS lightpanda-bin

FROM node:22-bookworm-slim

ENV NODE_ENV=production \
    LIGHTPANDA_BIN=/usr/local/bin/lightpanda \
    LIGHTPANDA_DISABLE_TELEMETRY=true \
    ADAPTER_BIND_ADDR=:8090

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

COPY --from=lightpanda-bin /bin/lightpanda /usr/local/bin/lightpanda

COPY lightpanda/package.json /app/package.json
RUN npm install --omit=dev

COPY _shared/node_runtime.mjs /app/_shared/node_runtime.mjs
COPY lightpanda/app.mjs /app/app.mjs

RUN chmod +x /usr/local/bin/lightpanda \
    && chown -R node:node /app

USER node
EXPOSE 8090

ENTRYPOINT ["node", "/app/app.mjs"]
