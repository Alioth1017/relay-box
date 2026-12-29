# syntax=docker/dockerfile:1
ARG SING_BOX_VERSION=1.14.11
ARG ACME_SH_VERSION=3.1.0

FROM ghcr.io/sagernet/sing-box:v${SING_BOX_VERSION} AS sing-box
FROM neilpang/acme.sh:${ACME_SH_VERSION} AS acme

FROM python:3.12-alpine

ARG RELAY_VERSION=

ENV HOME=/tmp \
    RELAY_DATA_DIR=/data \
    RELAY_VERSION=${RELAY_VERSION} \
    UPDATE_CHECK_ENABLED=true \
    SING_BOX_BIN=/usr/local/bin/sing-box \
    ACME_SH_HOME=/opt/acme.sh \
    ADMIN_ENABLED=true \
    ADMIN_HOST=0.0.0.0 \
    ADMIN_PORT=20890 \
    PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONPATH=/opt/relay-box

COPY requirements.txt /tmp/requirements.txt
RUN apk add --no-cache ca-certificates coreutils curl openssl tzdata \
    && pip install --no-cache-dir -r /tmp/requirements.txt \
    && rm -f /tmp/requirements.txt

COPY --from=sing-box /usr/local/bin/sing-box /usr/local/bin/sing-box
COPY --from=acme /root/.acme.sh /opt/acme.sh

WORKDIR /opt/relay-box
COPY app/ /opt/relay-box/app/

RUN addgroup -g 10001 -S relay \
    && adduser -u 10001 -S -G relay -h /tmp -s /sbin/nologin -H -D relay \
    && test -f /opt/acme.sh/acme.sh \
    && test -f /opt/acme.sh/dnsapi/dns_ali.sh \
    && python3 -m compileall -q /opt/relay-box/app \
    && printf '#!/bin/sh\nexec python3 -m app.cli "$@"\n' > /usr/local/bin/relay-cli \
    && chmod +x /usr/local/bin/relay-cli /usr/local/bin/sing-box /opt/acme.sh/acme.sh \
    && chmod -R a+rX /opt/relay-box /opt/acme.sh \
    && mkdir -p /data/cache /data/certs /data/acme \
    && chmod 700 /data/cache /data/certs /data/acme

VOLUME ["/data"]

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD ["relay-cli", "healthcheck"]

ENTRYPOINT ["python3", "-m", "app.supervisor"]
