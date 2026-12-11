# ---- Build stage ----
FROM rust:1-bookworm AS builder

WORKDIR /app

COPY Cargo.toml Cargo.lock ./
RUN mkdir -p src && printf 'pub fn configure() {} fn main() {}\n' > src/main.rs && \
    printf '' > src/lib.rs && \
    cargo fetch

COPY src ./src
COPY public ./public
COPY database ./database
RUN cargo build --release --locked

# ---- Runtime stage ----
FROM debian:bookworm-slim

RUN apt-get update && \
    apt-get install -y --no-install-recommends ca-certificates curl && \
    rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY --from=builder /app/target/release/providence-rust /usr/local/bin/providence
COPY --from=builder /app/public ./public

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
