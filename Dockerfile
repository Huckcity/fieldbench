# syntax=docker/dockerfile:1

FROM rust:1-bookworm AS builder
WORKDIR /src

RUN apt-get update && apt-get install -y --no-install-recommends pkg-config build-essential \
    && rm -rf /var/lib/apt/lists/*

COPY Cargo.toml Cargo.lock ./
COPY crates ./crates

RUN cargo build --release --locked --bin fieldbench

FROM debian:bookworm-slim AS runtime
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY --from=builder /src/target/release/fieldbench /usr/local/bin/fieldbench
COPY web/dist /app/web/dist

ENV FIELDBENCH_BIND="0.0.0.0:8080"
ENV FIELDBENCH_DB="/data/fieldbench-hub.sqlite"
ENV FIELDBENCH_STATIC_DIR="/app/web/dist"
EXPOSE 8080

CMD ["fieldbench", "serve"]
