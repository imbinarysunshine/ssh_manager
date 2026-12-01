FROM rust:1.90-bookworm AS build
WORKDIR /build
COPY portal/Cargo.* ./
COPY portal/src ./src
COPY portal/templates ./templates
COPY portal/static ./static
RUN cargo build --locked --release

FROM debian:bookworm-slim AS seed
RUN apt-get update && apt-get install -y --no-install-recommends python3-psycopg openssh-client && rm -rf /var/lib/apt/lists/*
WORKDIR /workspace

FROM debian:bookworm-slim AS web
COPY --from=build /build/target/release/access-portal /usr/local/bin/access-portal
WORKDIR /workspace

FROM web AS worker
RUN apt-get update && apt-get install -y --no-install-recommends ansible-core openssh-client && rm -rf /var/lib/apt/lists/*
