# Penthound control plane: FastAPI + built React SPA (Kubernetes-ready).
# Build: docker build -f containers/Dockerfile.control-plane -t penthound-web:latest .
# Run:   docker run -p 8080:8080 -e PENTHOUND_LLM=... -e LLM_API_KEY=... penthound-web:latest

FROM node:22-bookworm-slim AS web-build
WORKDIR /build/web
COPY web/package.json web/package-lock.json* ./
RUN npm ci
COPY web/ ./
RUN npm run build

FROM python:3.12-slim-bookworm AS runtime

ENV PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy

RUN apt-get update && apt-get install -y --no-install-recommends \
    curl \
    git \
    && rm -rf /var/lib/apt/lists/*

COPY --from=ghcr.io/astral-sh/uv:latest /uv /usr/local/bin/uv

WORKDIR /app
COPY pyproject.toml uv.lock README.md ./
# All packages declared in [tool.hatch.build.targets.wheel] must be present, or the
# project wheel build (uv sync) fails and the app crashes importing the routers below.
COPY penthound/ ./penthound/
COPY lymer/ ./lymer/
COPY venery/ ./venery/

RUN uv sync --frozen --no-dev --extra kubernetes

COPY --from=web-build /build/penthound/web/static ./penthound/web/static

RUN mkdir -p /data/penthound_runs /data/.penthound \
    && chown -R 65534:65534 /data /app

ENV PENTHOUND_WEB_HOST=0.0.0.0 \
    PENTHOUND_WEB_PORT=8080 \
    PENTHOUND_RUNTIME_BACKEND=kubernetes \
    HOME=/data

EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=40s --retries=3 \
    CMD curl -f http://127.0.0.1:8080/api/health || exit 1

USER 65534:65534
WORKDIR /app
# Run the installed console script directly. `uv run` would re-sync on every start
# (pulling dev deps over the network), which delays uvicorn and breaks startup
# in-cluster where egress to PyPI is blocked.
CMD ["/app/.venv/bin/penthound-web"]
