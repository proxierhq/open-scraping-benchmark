# syntax=docker/dockerfile:1

FROM node:22-bookworm-slim

ARG FIRECRAWL_VERSION=v2.8.0

ENV NODE_ENV=production \
    FIRECRAWL_VERSION=${FIRECRAWL_VERSION} \
    FIRECRAWL_API_URL=http://firecrawl-api:3002 \
    ADAPTER_BIND_ADDR=:8090

WORKDIR /app

COPY firecrawl/package.json /app/package.json
RUN npm install --omit=dev

COPY _shared/node_runtime.mjs /app/_shared/node_runtime.mjs
COPY firecrawl/proxy_gateway.mjs /app/firecrawl/proxy_gateway.mjs
COPY firecrawl/app.mjs /app/firecrawl/app.mjs

RUN chown -R node:node /app

USER node
EXPOSE 8090 8091

ENTRYPOINT ["node", "/app/firecrawl/app.mjs"]
