# Image for https://github.com/anthropics/oss-scanner.
# The scanner builds this file with the repository as the context, then audits /src with no network.
# Everything a later rebuild needs has to be fetched here.
#
# Matches the root workspace job in .gitlab-ci.yml (rust-latest): default features, dev profile,
# locked dependencies. Excluded crates (embedded, stm32, wasm, lnrod, vls-core-test,
# lightning-storage-server as its own workspace) are not built. vlsd still compiles the LSS client library.

FROM rust:1-bookworm

ENV DEBIAN_FRONTEND=noninteractive \
    RUST_BACKTRACE=1 \
    CARGO_TERM_COLOR=never

# protoc: vlsd/build.rs and lightning-storage-server/lib/build.rs (a vlsd dependency) run tonic-build.
# git: vls-util/build.rs records `git describe` into GIT_DESC.
RUN apt-get update && apt-get install -y --no-install-recommends \
        ca-certificates \
        git \
        pkg-config \
        protobuf-compiler \
    && rm -rf /var/lib/apt/lists/*

# Stable rustfmt/clippy for ordinary edits. Nightly rustfmt is what this repo uses for `cargo fmt`
# (rustfmt's ignore paths are nightly-only here).
RUN rustup component add rustfmt clippy \
    && rustup toolchain install nightly --profile minimal --component rustfmt

# scanner contract: the checkout lives at /src
COPY . /src
WORKDIR /src

# Image layers keep whole-second mtimes. Match them so cargo's fingerprints stay fresh.
RUN find /src -exec touch -h -d "@$(date +%s)" {} +

# Fetch and prebuild while the network is still available. Dev profile keeps debug assertions
# and overflow checks. Do not pass --all-features: vls-protocol's log-secrets feature prints secrets.
RUN cargo fetch --locked \
    && cargo build --locked --workspace --bins --tests \
    && cargo test --locked --workspace --no-run \
    && cargo test --locked -p vls-persist --features redb-kvv --no-run \
    && cargo build --locked -p vls-persist --no-default-features --features no-std,kvv

# Show that the suite runs. A failing or timed-out test must not discard the image.
RUN timeout 1800 cargo test --locked --workspace \
    || echo "WARNING: cargo test reported failures"

# From here on, cargo must not try to reach a registry. The audit runs offline.
ENV CARGO_NET_OFFLINE=true
