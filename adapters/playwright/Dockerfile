# syntax=docker/dockerfile:1

FROM node:22-bookworm-slim

ENV NODE_ENV=production \
    PLAYWRIGHT_BROWSERS_PATH=/ms-playwright \
    ADAPTER_BIND_ADDR=:8090

WORKDIR /app

# Install virtual display + Playwright / Google Chrome runtime dependencies.
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    curl \
    gnupg \
    libatomic1 \
    xvfb \
    xauth \
    && rm -rf /var/lib/apt/lists/*

COPY playwright/package.json /app/package.json
RUN npm install --omit=dev \
    && npx playwright install --with-deps chrome \
    && rm -rf /var/lib/apt/lists/*

COPY _shared/node_runtime.mjs _shared/entrypoint-xvfb.sh /app/_shared/
COPY playwright/app.mjs /app/app.mjs

RUN chmod +x /app/_shared/entrypoint-xvfb.sh \
    && mkdir -p /ms-playwright \
    && chown -R node:node /app /ms-playwright

USER node
EXPOSE 8090

ENTRYPOINT ["/app/_shared/entrypoint-xvfb.sh", "node", "/app/app.mjs"]
