# syntax=docker/dockerfile:1

FROM node:22-bookworm-slim

ENV NODE_ENV=production \
    PLAYWRIGHT_BROWSERS_PATH=/ms-playwright \
    CRAWLEE_MEMORY_MBYTES=1024 \
    ADAPTER_BIND_ADDR=:8090

WORKDIR /app

COPY crawlee-js/package.json /app/package.json
RUN npm install --omit=dev \
    && npx playwright install --with-deps chromium \
    && rm -rf /var/lib/apt/lists/*

COPY _shared/node_runtime.mjs /app/_shared/node_runtime.mjs
COPY crawlee-js/app.mjs /app/app.mjs

RUN chown -R node:node /app /ms-playwright

USER node
EXPOSE 8090

ENTRYPOINT ["node", "/app/app.mjs"]
