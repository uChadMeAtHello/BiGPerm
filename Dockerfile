# BiGPerm v8.0.0 — Hardened Linux Container Image
FROM python:3.12-slim

ARG INSTALL_BGPSTREAM=0

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    BIGPERM_BIND_HOST=0.0.0.0 \
    BIGPERM_PORT=8000 \
    BIGPERM_DATA_DIR=/data

RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates \
    && if [ "$INSTALL_BGPSTREAM" = "1" ]; then apt-get install -y --no-install-recommends bgpstream || true; fi \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd -g 10001 bigperm \
    && useradd -u 10001 -g bigperm -d /app -s /usr/sbin/nologin bigperm \
    && mkdir -p /app /data && chown -R bigperm:bigperm /app /data

WORKDIR /app
COPY --chown=bigperm:bigperm VERSION *.py /app/
COPY --chown=bigperm:bigperm templates /app/templates
COPY --chown=bigperm:bigperm static /app/static
COPY --chown=bigperm:bigperm fixtures /app/fixtures

USER 10001:10001
VOLUME ["/data"]
EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/api/session', timeout=3)"

CMD ["python", "/app/app.py"]
