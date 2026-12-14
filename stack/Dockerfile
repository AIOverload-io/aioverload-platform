# The local stack's images (ADR-0032 M1b, ADR-0038/ADR-0039 M2 cutover):
# one multi-stage Dockerfile builds the control plane, the separately
# deployed harness and the bootstrap CLI from the workspace root context.
# Every image is debian:trixie-slim (the rust:1.97.1-slim base's own
# Debian) with ca-certificates (the connector and the harness call public
# HTTPS APIs) and curl (the healthchecks).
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
        -p aioverload-app \
        -p aioverload-harness \
        -p aioverload-iam-cli \
    && mkdir -p /out \
    && cp target/release/aioverload-app \
          target/release/aioverload-harness \
          target/release/aioverload-iam-cli \
          /out/

# The shared runtime: non-root by default (the control-plane workers are the
# documented exception — they alone receive the Docker socket).
FROM debian:trixie-slim AS runtime
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --gid 10001 aioverload \
    && useradd --uid 10001 --gid aioverload --no-create-home --shell /usr/sbin/nologin aioverload

# The control plane (ADR-0038/ADR-0039): one artifact run as two `app-api`
# replicas (guarded HTTP + Portal, no socket, no background loops) and two
# `app-worker` replicas (DBOS, consumers, reconcilers, outbox relays, GC and
# Docker), hosting IAM, launcher, Flow workflows, Factory workitems,
# official GitHub connector and sandbox over their per-domain stores.
FROM runtime AS app
COPY --from=build /out/aioverload-app /usr/local/bin/aioverload-app
# The committed harness adapter catalog, referenced by app.toml's
# launcher.catalog.file.
COPY crates/aioverload-launcher/catalog/harnesses.toml /etc/aioverload/harnesses.toml
# Only app-worker-1/2 drive the container engine: compose mounts
# /var/run/docker.sock on those two services only and they run as root
# (Docker Desktop's socket is root-owned). Never --privileged; documented
# in stack/README.md.
USER root
ENTRYPOINT ["aioverload-app"]

# The separately deployed own harness: never receives the Docker socket;
# its built-in exec/file tools call the app's guarded sandbox API.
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
