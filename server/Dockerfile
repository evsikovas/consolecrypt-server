# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Alexander Evsikov <i@evsikov.net>
#
# Uses the built-in BuildKit frontend (no `# syntax=` line, so building does
# not need to fetch a frontend image from a registry).
#
# ConsoleCrypt server image. Build from the REPOSITORY ROOT (the server
# depends on the shared crates in ./crates):
#
#   docker build -f server/Dockerfile -t consolecrypt-server .
#
# Runtime: distroless (glibc, no shell, no package manager), non-root.

ARG RUST_IMAGE=rust:1.98-slim-bookworm@sha256:ff521445a372125ed4f76e1453a1f8098f2d05332d1601d30db1c1f62757e730
ARG RUNTIME_IMAGE=gcr.io/distroless/cc-debian12:nonroot@sha256:9dac0a79194e45a7da0158a9c6da57b217585af0786db3845d1f0ec1a0dd182f

FROM ${RUST_IMAGE} AS build
WORKDIR /src
COPY rust-toolchain.toml ./
COPY crates ./crates
COPY server ./server
WORKDIR /src/server
ARG TARGETARCH
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/server/target,id=consolecrypt-server-${TARGETARCH},sharing=locked \
    cargo build --release --locked --bin consolecrypt-server \
    && cp target/release/consolecrypt-server /consolecrypt-server

FROM ${RUNTIME_IMAGE}
ARG SOURCE_REVISION=unknown
ARG SERVER_VERSION=unknown
ARG SOURCE_URL=https://github.com/evsikovas/consolecrypt-server
LABEL org.opencontainers.image.revision="${SOURCE_REVISION}" \
      org.opencontainers.image.version="${SERVER_VERSION}" \
      org.opencontainers.image.title="consolecrypt-server" \
      org.opencontainers.image.description="Self-hosted zero-knowledge sync server for ConsoleCrypt" \
      org.opencontainers.image.licenses="AGPL-3.0-only" \
      org.opencontainers.image.authors="Alexander Evsikov <i@evsikov.net>" \
      org.opencontainers.image.vendor="Alexander Evsikov" \
      org.opencontainers.image.source="https://github.com/evsikovas/consolecrypt-server" \
      org.opencontainers.image.url="https://consolecrypt.dev" \
      org.opencontainers.image.documentation="https://github.com/evsikovas/consolecrypt-docs"
COPY --from=build /consolecrypt-server /usr/local/bin/consolecrypt-server
USER 65532:65532
ENV CC_SOURCE_CODE_URL=${SOURCE_URL} \
    CC_LISTEN_ADDR=0.0.0.0:8080 \
    CC_METRICS_LISTEN=0.0.0.0:9090 \
    CC_LOG_FORMAT=json
EXPOSE 8080 9090
HEALTHCHECK --interval=10s --timeout=5s --start-period=10s --retries=3 \
    CMD ["/usr/local/bin/consolecrypt-server", "healthcheck"]
ENTRYPOINT ["/usr/local/bin/consolecrypt-server"]
CMD ["serve"]
