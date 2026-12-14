# syntax=docker/dockerfile:1.7

# ---- Build stage ----
FROM rust:1-bookworm AS builder

WORKDIR /app

COPY Cargo.toml Cargo.lock ./
COPY src ./src
COPY database ./database

RUN --mount=type=cache,id=providence-cargo-registry,target=/usr/local/cargo/registry \
    --mount=type=cache,id=providence-cargo-git,target=/usr/local/cargo/git \
    --mount=type=cache,id=providence-cargo-target,target=/app/target \
    cargo build --release --locked && \
    cp /app/target/release/providence-rust /tmp/providence

# ---- Runtime stage ----
FROM debian:bookworm-slim

RUN apt-get update && \
    apt-get install -y --no-install-recommends ca-certificates curl && \
    rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY --from=builder /tmp/providence /usr/local/bin/providence
COPY public ./public

ENV APP_NAME="Providence" \
    APP_ENV=production \
    APP_DEBUG=false \
    HOST=0.0.0.0 \
    PORT=9999 \
    SERVER_HOST=0.0.0.0 \
    SERVER_PORT=9999 \
    DATA_DIR=/app/data

RUN chmod 0755 /usr/local/bin/providence && mkdir -p /app/data && chown -R nobody:nogroup /app

USER nobody
EXPOSE 9999

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD curl -fsS http://127.0.0.1:9999/healthz || exit 1

CMD ["providence"]
