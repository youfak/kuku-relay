FROM rust:1-bookworm AS builder
WORKDIR /src
ARG KUKU_RELAY_BUILD_VERSION=""
ARG KUKU_RELAY_REVISION=""
ENV KUKU_RELAY_BUILD_VERSION=${KUKU_RELAY_BUILD_VERSION} \
    KUKU_RELAY_REVISION=${KUKU_RELAY_REVISION}
COPY Cargo.toml Cargo.lock build.rs VERSION ./
COPY src ./src
RUN cargo build --release --locked

FROM debian:bookworm-slim AS runtime
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --home /app --create-home kuku \
    && mkdir -p /data /certs /opt/kuku-relay/bin \
    && chown -R kuku:kuku /data /certs /opt/kuku-relay/bin \
    && chmod 0750 /data /certs /opt/kuku-relay/bin

WORKDIR /app
COPY --from=builder --chown=kuku:kuku /src/target/release/kuku-relay /opt/kuku-relay/bin/kuku-relay
RUN chmod 0755 /opt/kuku-relay/bin/kuku-relay \
    && ln -sfn /opt/kuku-relay/bin/kuku-relay /usr/local/bin/kuku-relay
USER kuku

ARG KUKU_RELAY_BUILD_VERSION=""
ARG KUKU_RELAY_REVISION=""
LABEL org.opencontainers.image.source="https://github.com/youfak/kuku-relay" \
      org.opencontainers.image.version="${KUKU_RELAY_BUILD_VERSION}" \
      org.opencontainers.image.revision="${KUKU_RELAY_REVISION}" \
      org.opencontainers.image.licenses="MIT"

# Private Self-Hosted Mode (default, auto_update_enabled = false): set KUKU_RELAY_KEY (or RELAY_MODE=self-hosted)
# Community Contributed Mode (dual-signed auto_update_enabled = true by default; pass RELAY_AUTO_UPDATE=false to lock OFF):
#   mount -v kuku-relay-state:/data and set:
#   KUKU_ENROLL_TOKEN=<single-use-token>
#   KUKU_CLOUD_URL=https://control-remote.kukuvm.com (optional; defaults to https://control-remote.kukuvm.com)
#   RELAY_STATE_FILE=/data/contributed-state.json
ENV RELAY_HOST=0.0.0.0 \
    RELAY_PORT=17690 \
    RELAY_PUBLIC_IP= \
    RELAY_MODE= \
    RELAY_AUTO_UPDATE= \
    KUKU_ADMIN_STATE_FILE=/data/admin.json \
    KUKU_RELAY_PUBKEY= \
    KUKU_CLOUD_URL= \
    RELAY_STATE_FILE= \
    RELAY_TLS_CERT_DIR= \
    RELAY_TLS_CERT= \
    RELAY_TLS_KEY=

EXPOSE 17690/tcp 17690/udp
# 仅探测容器内的匿名回环地址；TLS-only 节点的域名证书通常不含 127.0.0.1。
HEALTHCHECK --interval=15s --timeout=5s --start-period=5s --retries=3 \
    CMD curl --noproxy '*' --max-time 2 -fs "http://127.0.0.1:${RELAY_PORT:-17690}/healthz" || \
        curl --noproxy '*' --max-time 2 -kfsS "https://127.0.0.1:${RELAY_PORT:-17690}/healthz" || exit 1

ENTRYPOINT ["/opt/kuku-relay/bin/kuku-relay"]
