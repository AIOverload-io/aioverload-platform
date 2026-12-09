# The standalone stack's images (ADR-0032 M1b): one multi-stage Dockerfile
# builds every daemon image from the workspace root context. One process per
# container; every image is debian:trixie-slim (the rust:1.97.1-slim base's
# own Debian) with ca-certificates (the connector and the harness call
# public HTTPS APIs) and curl (the healthchecks).
#
# Build (from the workspace root):
#   docker compose -f stack/compose.yml build
#
# The build stage is shared by every target: compose builds it once and
# every service image reuses it.

FROM rust:1.97.1-slim AS build
WORKDIR /build
# The committed .sqlx caches keep the query macros offline (ADR-0024 §4).
ENV SQLX_OFFLINE=true
COPY . .
# The cargo registry/git and target caches ride BuildKit cache mounts, so a
# rebuild after a source change only recompiles what changed. The binaries
# are copied out of the cache in the same layer.
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/usr/local/cargo/git \
    --mount=type=cache,target=/build/target \
    cargo build --locked --release \
        -p aioverload-iam-server \
        -p aioverload-sandbox \
        -p aioverload-harness \
        -p aioverload-launcher \
        -p aioverload-workflows \
        -p aioverload-workitems \
        -p aioverload-connectors \
        -p aioverload-iam-cli \
        -p aioverload-portal \
    && mkdir -p /out \
    && cp target/release/aioverload-iam-server \
          target/release/aioverload-sandbox \
          target/release/aioverload-harness \
          target/release/aioverload-launcher \
          target/release/aioverload-workflows \
          target/release/aioverload-workitems \
          target/release/github-connector \
          target/release/aioverload-iam-cli \
          target/release/aioverload-portal \
          /out/

# The shared runtime: non-root by default (the sandbox is the documented
# exception — it alone receives the Docker socket).
FROM debian:trixie-slim AS runtime
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 aioverload \
    && useradd --uid 10001 --gid aioverload --no-create-home --shell /usr/sbin/nologin aioverload

FROM runtime AS iam
COPY --from=build /out/aioverload-iam-server /usr/local/bin/aioverload-iam-server
USER aioverload
ENTRYPOINT ["aioverload-iam-server"]

FROM runtime AS sandbox
COPY --from=build /out/aioverload-sandbox /usr/local/bin/aioverload-sandbox
# The sandbox alone drives the container engine: compose mounts
# /var/run/docker.sock and the service runs as root (Docker Desktop's
# socket is root-owned). Never --privileged; documented in stack/README.md.
USER root
ENTRYPOINT ["aioverload-sandbox"]

FROM runtime AS harness
COPY --from=build /out/aioverload-harness /usr/local/bin/aioverload-harness
# The daemon resolves its committed catalogs against the compile-time
# CARGO_MANIFEST_DIR (/build/crates/aioverload-harness in the builder);
# ship them at that exact path.
COPY crates/aioverload-harness/catalogs/models.json \
     crates/aioverload-harness/catalogs/tools.json \
     /build/crates/aioverload-harness/catalogs/
USER aioverload
ENTRYPOINT ["aioverload-harness"]

FROM runtime AS launcher
COPY --from=build /out/aioverload-launcher /usr/local/bin/aioverload-launcher
# The committed harness adapter catalog, referenced by the stack config's
# catalog.file.
COPY crates/aioverload-launcher/catalog/harnesses.toml /etc/aioverload/harnesses.toml
USER aioverload
ENTRYPOINT ["aioverload-launcher"]

FROM runtime AS workflows
COPY --from=build /out/aioverload-workflows /usr/local/bin/aioverload-workflows
USER aioverload
ENTRYPOINT ["aioverload-workflows"]

FROM runtime AS workitems
COPY --from=build /out/aioverload-workitems /usr/local/bin/aioverload-workitems
USER aioverload
ENTRYPOINT ["aioverload-workitems"]

FROM runtime AS github-connector
COPY --from=build /out/github-connector /usr/local/bin/github-connector
USER aioverload
ENTRYPOINT ["github-connector"]

# The portal (ADR-0032 §1, M2): the presentation-only static asset server —
# no store, no bus, no credential; the non-root runtime like every daemon
# except the sandbox.
FROM runtime AS portal
COPY --from=build /out/aioverload-portal /usr/local/bin/aioverload-portal
USER aioverload
ENTRYPOINT ["aioverload-portal"]

# The bootstrap one-shot: the iam-cli plus the stack's machine declarations
# and the committed workflow definitions. Never a permanent container.
FROM runtime AS bootstrap
COPY --from=build /out/aioverload-iam-cli /usr/local/bin/aioverload-iam-cli
COPY crates/aioverload-workitems/contracts/workflows/story-refinement.json \
     crates/aioverload-workitems/contracts/workflows/story-implementation.json \
     /opt/aioverload/definitions/
COPY stack/bootstrap/machines.json /opt/aioverload/machines.json
USER aioverload
ENTRYPOINT ["aioverload-iam-cli"]
