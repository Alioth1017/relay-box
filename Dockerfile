# syntax=docker/dockerfile:1
ARG SING_BOX_VERSION=1.14.9

FROM ghcr.io/sagernet/sing-box:v${SING_BOX_VERSION} AS sing-box

FROM python:3.12-alpine

ARG RELAY_VERSION=

ENV RELAY_DATA_DIR=/data \
    RELAY_VERSION=${RELAY_VERSION} \
    UPDATE_CHECK_ENABLED=true \
    SING_BOX_BIN=/usr/local/bin/sing-box \
    ADMIN_ENABLED=true \
    ADMIN_HOST=0.0.0.0 \
    ADMIN_PORT=20890 \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONPATH=/opt/relay-box

COPY requirements.txt /tmp/requirements.txt
RUN apk add --no-cache ca-certificates curl openssl tzdata \
    && pip install --no-cache-dir -r /tmp/requirements.txt \
    && rm -f /tmp/requirements.txt

COPY --from=sing-box /usr/local/bin/sing-box /usr/local/bin/sing-box

WORKDIR /opt/relay-box
COPY app/ /opt/relay-box/app/

RUN printf '#!/bin/sh\nexec python3 -m app.cli "$@"\n' > /usr/local/bin/relay-cli \
    && chmod +x /usr/local/bin/relay-cli /usr/local/bin/sing-box \
    && mkdir -p /data/cache /data/certs \
    && chmod 700 /data/certs

VOLUME ["/data"]

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD ["relay-cli", "healthcheck"]

ENTRYPOINT ["python3", "-m", "app.supervisor"]
