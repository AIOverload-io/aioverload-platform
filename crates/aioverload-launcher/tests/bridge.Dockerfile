# The bridge image of the deployment suite (tests/deployment.rs): a Docker
# fixture, never a Cargo dependency — the launcher composes real
# AgentDeployments whose bridge sidecar is the real bridge binary, and the
# suite pushes this image to a throwaway registry the sandbox pulls from.
#
# The build context is a checkout of the public AIOverload-io/aioverload-bridge
# repository (the bridge repo carries no Dockerfile of its own):
#
#   git clone https://github.com/AIOverload-io/aioverload-bridge bridge-checkout
#   git -C bridge-checkout checkout <accepted-sha>
#   docker build -t aioverload-bridge:test -f tests/bridge.Dockerfile bridge-checkout
#   cargo test --locked --test deployment
#
# CI does exactly this in the test job (`.github/workflows/ci.yml`), with the
# accepted SHA pinned in the workflow's bridge checkout step — bump that ref
# when a new bridge version is accepted; the suite then proves whatever the
# pinned image contains. The image tag is referenced only by the test, which
# pins it into the launcher's `deployment.bridge_image` (platform-pinned
# infrastructure, never caller-supplied — ADR-0020).

FROM rust:slim AS build
WORKDIR /src
COPY . .
RUN cargo build --release --locked

FROM debian:bookworm-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/*
COPY --from=build /src/target/release/aioverload-bridge /usr/local/bin/bridge
ENTRYPOINT ["/usr/local/bin/bridge"]
