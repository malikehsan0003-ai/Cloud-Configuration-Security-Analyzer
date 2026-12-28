# ─────────────────────────────────────────────────────────────
# CloudGuard Security Analyzer — Dockerfile
# Multi-stage hardened production build on Node 20 Alpine
# ─────────────────────────────────────────────────────────────

# ── Stage 1: Install production dependencies ───────────────
FROM node:20-alpine AS deps
WORKDIR /app
COPY package.json package-lock.json* ./
RUN npm ci --omit=dev && npm cache clean --force

# ── Stage 2: Hardened production runtime ───────────────────
FROM node:20-alpine AS production
WORKDIR /app

LABEL org.opencontainers.image.title="CloudGuard Security Analyzer" \
      org.opencontainers.image.description="Cloud, .env, Dockerfile, IaC & GitHub Repository Security Scanner" \
      org.opencontainers.image.version="1.0.0" \
      org.opencontainers.image.source="https://github.com/malikehsan0003-ai/Cloud-Configuration-Security-Analyzer"

# Security: create dedicated non-root user and group
RUN addgroup -S appgroup && adduser -S appuser -G appgroup

# Copy production dependencies and application source
COPY --from=deps --chown=appuser:appgroup /app/node_modules ./node_modules
COPY --chown=appuser:appgroup package.json ./
COPY --chown=appuser:appgroup src/ ./src/
COPY --chown=appuser:appgroup public/ ./public/
COPY --chown=appuser:appgroup samples/ ./samples/
COPY --chown=appuser:appgroup scripts/ ./scripts/

USER appuser

ENV NODE_ENV=production \
    PORT=3000

EXPOSE 3000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD node scripts/health-check.js http://localhost:3000/health || exit 1

CMD ["node", "src/server.js"]
