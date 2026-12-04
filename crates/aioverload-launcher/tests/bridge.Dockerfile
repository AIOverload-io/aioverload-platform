# The bridge image of the deployment suite (tests/deployment.rs): a Docker
# fixture, never a Cargo dependency — the launcher composes real
# AgentDeployments whose bridge sidecar is the real bridge binary, and the
# suite pushes this image to a throwaway registry the sandbox pulls from.
#
# Monorepo build (ADR-0024 §4, correction 4): the build context is the
# WORKSPACE ROOT and the binary is built from local source with the
# workspace lock — no sibling checkout, no SHA pinning (the workspace is
# the pin):
#
#   docker build -t aioverload-bridge:test -f crates/aioverload-launcher/tests/bridge.Dockerfile .
#   cargo test -p aioverload-launcher --locked --test deployment
#
# CI does exactly this in the crate job before the launcher test step (the
# committed non-Cargo edge launcher -> bridge makes a bridge change run that
# job). The image tag is referenced only by the test, which pins it into the
# launcher's `deployment.bridge_image` (platform-pinned infrastructure,
# never caller-supplied — ADR-0020).

FROM rust:slim AS build
WORKDIR /src
COPY . .
RUN cargo build --release --locked -p aioverload-bridge

FROM debian:bookworm-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/*
COPY --from=build /src/target/release/aioverload-bridge /usr/local/bin/bridge
ENTRYPOINT ["/usr/local/bin/bridge"]
