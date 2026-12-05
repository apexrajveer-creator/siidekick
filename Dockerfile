# Siidekick broker container (judging contract: MCP on 0.0.0.0:8200/mcp, config from env, no internet at run time).
#
#   docker build -t siidekick .
#   docker run --rm -p 8200:8200 -p 8300:8300 \
#     -e SENTINEL_BROKER_TOKEN=<broker token> \
#     -e SENTINEL_UPSTREAM_URL=http://<tool server>:8100/mcp \
#     -e SENTINEL_APPROVER_URL=http://<tool server>:8102/approve \
#     -e SENTINEL_CATALOG_DIR=/catalog -v <catalog dir>:/catalog:ro \
#     -v <audit dir>:/var/log/siidekick \
#     siidekick
#
# Audit log: /var/log/siidekick/audit.jsonl (+ .pub and .head sidecars). Mount a volume there to collect it.
# Signing key: /var/lib/siidekick/audit-signing.key (deliberately not in the log volume).
# SOC dashboard: port 8300.
FROM ghcr.io/astral-sh/uv:python3.12-bookworm-slim

WORKDIR /app
ENV UV_COMPILE_BYTECODE=1 UV_LINK_MODE=copy PYTHONUNBUFFERED=1
COPY pyproject.toml uv.lock README.md LICENSE ./
COPY vendor ./vendor
COPY siidekick ./siidekick
COPY policies ./policies
RUN uv sync --frozen --no-dev && mkdir -p /var/log/siidekick /var/lib/siidekick

ENV SENTINEL_BROKER_HOST=0.0.0.0 \
    SENTINEL_BROKER_PORT=8200 \
    SENTINEL_UPSTREAM_URL=http://host.docker.internal:8100/mcp \
    SENTINEL_APPROVER_URL=http://host.docker.internal:8102/approve \
    SIIDEKICK_POLICY=/app/policies/policy.yaml \
    SIIDEKICK_AUDIT_LOG=/var/log/siidekick/audit.jsonl \
    SIIDEKICK_STATE_DIR=/var/lib/siidekick \
    SIIDEKICK_DASHBOARD_HOST=0.0.0.0
EXPOSE 8200 8300
VOLUME ["/var/log/siidekick"]
CMD ["uv", "run", "--no-sync", "siidekick", "up"]
