# ---- Build stage ----
FROM rust:1-bookworm AS builder

WORKDIR /app

RUN apt-get update && \
    apt-get install -y --no-install-recommends lld clang && \
    rm -rf /var/lib/apt/lists/*
ENV RUSTFLAGS="-C linker=clang -C link-arg=-fuse-ld=lld" \
    CARGO_PROFILE_RELEASE_DEBUG=0 \
    CARGO_INCREMENTAL=0
ARG RUST_BUILD_JOBS=""

# Step A: Compile & cache third-party dependencies separately from app source
COPY Cargo.toml Cargo.lock ./
RUN mkdir -p src && \
    printf 'fn main() {}\n' > src/main.rs && \
    printf '' > src/lib.rs && \
    env ${RUST_BUILD_JOBS:+CARGO_BUILD_JOBS="$RUST_BUILD_JOBS"} cargo build --release --locked && \
    rm -rf src target/release/providence-rust target/release/deps/libapp* target/release/deps/providence_rust* target/release/.fingerprint/providence-rust-* target/release/.fingerprint/app-*

# Step B: Compile only app & providence-rust using cached dependencies
COPY src ./src
COPY database ./database
RUN touch src/main.rs src/lib.rs && \
    env ${RUST_BUILD_JOBS:+CARGO_BUILD_JOBS="$RUST_BUILD_JOBS"} cargo build --release --locked && \
    cp target/release/providence-rust /tmp/providence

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
