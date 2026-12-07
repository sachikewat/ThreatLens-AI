# syntax=docker/dockerfile:1

FROM node:24-alpine AS builder
WORKDIR /app

COPY package.json ./
RUN npm install --legacy-peer-deps

COPY tsconfig.json vite.config.ts index.html metadata.json firebase-applet-config.json server.ts ./
COPY src ./src

RUN npm run build \
  && npm prune --omit=dev --legacy-peer-deps \
  && npm install --no-save --legacy-peer-deps tsx \
  && npm cache clean --force

FROM node:24-alpine AS runner
WORKDIR /app

ENV NODE_ENV=production
ENV PORT=3000

COPY --from=builder /app/node_modules ./node_modules
COPY --from=builder /app/dist ./dist
COPY package.json server.ts firebase-applet-config.json tsconfig.json ./
COPY src ./src

RUN chown -R node:node /app
USER node

EXPOSE 3000

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
  CMD sh -c 'wget -qO- "http://127.0.0.1:${PORT:-3000}/api/health" || exit 1'

CMD ["./node_modules/.bin/tsx", "server.ts"]
