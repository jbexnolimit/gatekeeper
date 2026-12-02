FROM rust:1-bookworm AS builder

WORKDIR /app

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
       build-essential cmake perl pkg-config \
    && rm -rf /var/lib/apt/lists/*

COPY Cargo.toml Cargo.lock ./
COPY src ./src
COPY migrations ./migrations

RUN cargo build --locked --release \
    --bin gatekeeper \
    --bin bootstrap_admin

FROM debian:bookworm-slim AS runtime

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
       ca-certificates curl libgcc-s1 \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --create-home app

COPY --from=builder --chown=app:app \
    /app/target/release/gatekeeper /usr/local/bin/gatekeeper
COPY --from=builder --chown=app:app \
    /app/target/release/bootstrap_admin /usr/local/bin/bootstrap_admin

USER app
EXPOSE 8001

ENTRYPOINT ["/usr/local/bin/gatekeeper"]
