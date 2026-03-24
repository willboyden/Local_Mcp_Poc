# =============================================================================
# OWASP Checker MCP Server (Node.js) — Hardened Container Image
# =============================================================================
# Security design:
#   - Multi-stage build to minimize attack surface
#   - Node.js slim base — no extra OS packages in runtime
#   - Non-root user with read-only filesystem
#   - npm not available in final image (no runtime installs)
#   - Pinned dependencies via package-lock.json (OWASP A03)
#   - Health check for Kubernetes liveness probes
# =============================================================================

# ---------- Stage 1: Build ----------
FROM node:20-slim AS builder

WORKDIR /build

# Copy dependency manifests first (cache layer)
COPY package.json package-lock.json ./
RUN npm ci --ignore-scripts

# Copy source and build
COPY tsconfig.json ./
COPY src/ ./src/
RUN npm run build

# Prune dev dependencies for smaller runtime
RUN npm prune --production

# ---------- Stage 2: Runtime ----------
FROM node:20-slim AS runtime

# Security labels
LABEL maintainer="enterprise-security@yourcompany.com" \
      description="OWASP Code Checker MCP Server (Node.js) — hardened container" \
      version="1.0.0" \
      org.opencontainers.image.source="internal" \
      org.opencontainers.image.vendor="Enterprise Insurance Security Team"

ENV NODE_ENV=production \
    # Harden Node.js runtime
    NODE_OPTIONS="--max-old-space-size=384 --disable-proto=delete"

# Create non-root user (OWASP A01 — principle of least privilege)
RUN groupadd --gid 10001 mcpuser && \
    useradd --uid 10001 --gid mcpuser --shell /usr/sbin/nologin --no-create-home mcpuser && \
    # Remove npm/npx from runtime image (A02 — reduce misconfiguration risk)
    rm -rf /usr/local/lib/node_modules/npm /usr/local/bin/npm /usr/local/bin/npx

# Copy built application from builder
WORKDIR /app
COPY --from=builder /build/dist/ ./dist/
COPY --from=builder /build/node_modules/ ./node_modules/
COPY --from=builder /build/package.json ./

# Create scan workspace (mounted as volume at runtime)
RUN mkdir -p /scan && chown mcpuser:mcpuser /scan

# Switch to non-root (A01)
USER mcpuser:mcpuser

# Health check
HEALTHCHECK --interval=30s --timeout=5s --retries=3 \
    CMD node -e "require('./dist/index.js'); console.log('ok')" || exit 1

# Default entrypoint: stdio transport
ENTRYPOINT ["node", "dist/index.js"]
