# Multi-stage zero-knowledge rdio-relay container for Heroku / Docker / Fly
FROM rust:1-slim-bookworm AS builder

RUN apt-get update && apt-get install -y --no-install-recommends \
    gcc \
    libc6-dev \
    pkg-config \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY Cargo.toml Cargo.lock ./
COPY crates/rdio-crypto/Cargo.toml crates/rdio-crypto/Cargo.toml
COPY crates/rdio-protocol/Cargo.toml crates/rdio-protocol/Cargo.toml
COPY crates/rdio-core/Cargo.toml crates/rdio-core/Cargo.toml
COPY crates/rdio-relay/Cargo.toml crates/rdio-relay/Cargo.toml
COPY crates/rdio-cli/Cargo.toml crates/rdio-cli/Cargo.toml
COPY crates ./crates

RUN cargo build --release --locked -p rdio-relay

FROM debian:bookworm-slim AS runtime

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --create-home rdio

WORKDIR /home/rdio
COPY --from=builder /app/target/release/rdio-relay /usr/local/bin/rdio-relay

USER rdio

ENV HOST=0.0.0.0
ENV RDIO_RELAY_DB=/tmp/rdio-relay.db
ENV RUST_LOG=rdio_relay=info

CMD ["rdio-relay"]
