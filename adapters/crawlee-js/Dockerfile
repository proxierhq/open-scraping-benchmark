# syntax=docker/dockerfile:1

FROM node:22-bookworm-slim

ENV NODE_ENV=production \
    PLAYWRIGHT_BROWSERS_PATH=/ms-playwright \
    CRAWLEE_MEMORY_MBYTES=1800 \
    ADAPTER_BIND_ADDR=:8090

WORKDIR /app

# Install headless Chromium runtime libraries explicitly (no virtual display).
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    fonts-liberation \
    libasound2 \
    libatk-bridge2.0-0 \
    libatk1.0-0 \
    libatspi2.0-0 \
    libcairo2 \
    libcups2 \
    libdbus-1-3 \
    libdrm2 \
    libgbm1 \
    libglib2.0-0 \
    libgtk-3-0 \
    libnspr4 \
    libnss3 \
    libpango-1.0-0 \
    libpangocairo-1.0-0 \
    libx11-6 \
    libx11-xcb1 \
    libxcb1 \
    libxcomposite1 \
    libxdamage1 \
    libxext6 \
    libxfixes3 \
    libxkbcommon0 \
    libxrandr2 \
    && rm -rf /var/lib/apt/lists/*

COPY crawlee-js/package.json /app/package.json
RUN npm install --omit=dev \
    && npx playwright install chromium

COPY _shared/node_runtime.mjs /app/_shared/node_runtime.mjs
COPY crawlee-js/app.mjs /app/app.mjs

RUN chown -R node:node /app /ms-playwright

USER node
EXPOSE 8090

ENTRYPOINT ["node", "/app/app.mjs"]
