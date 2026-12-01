FROM python:3.11-slim

LABEL maintainer="Irina Vetlugina <polutshe@mail.ru>"
LABEL description="CaseCompiler v13.0-Institutional — Deterministic L7 Semantic Firewall, DRP Clearing Node & MCP Server"
LABEL org.opencontainers.image.source="https://doi.org/10.5281/zenodo.24516089"

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    CASE_FILTER_HOST=0.0.0.0 \
    CASE_FILTER_PORT=8080 \
    CASE_FILTER_STATE_PATH=/data/merkle_state.json \
    CASE_FILTER_AUDIT_LOG=/data/audit_log.jsonl

WORKDIR /app

# Optional Ed25519 support (core runs with zero external dependencies)
RUN pip install --no-cache-dir cryptography>=42.0.0

COPY case_compiler_v13.py server_v13.py mcp_server_v13.py pyproject.toml test_case_compiler_v13.py ./

RUN mkdir -p /data && useradd -m -u 10001 caseuser && chown -R caseuser:caseuser /app /data
USER caseuser

EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
    CMD python3 -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8080/health')" || exit 1

CMD ["python3", "server_v13.py", "--host", "0.0.0.0", "--port", "8080"]
