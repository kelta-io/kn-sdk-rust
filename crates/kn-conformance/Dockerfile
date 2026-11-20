# syntax=docker/dockerfile:1
#
# The conformance kit's image (kn-dev spec p4/10 C27, D4): a static musl binary on distroless, no
# shell, a non-root user. It holds no key: the kit generates its signing keys at start.
#
# Built from the repo root (spec ops/monorepo D10): the context is `.`, and
# Dockerfile.dockerignore beside this file admits only the workspace's Rust inputs. The binary has
# no private dependency, so the build needs no SSH key and no token:
#
#   docker build -f kn-sdk-rust/crates/kn-conformance/Dockerfile -t kn-conformance .
#
# CI's Images job builds it on `push: main` when its inputs changed (monorepo/affects.toml).
#
#   docker run --rm --network <the module's network> -v "$PWD/out:/out" kn-conformance run \
#     --listen 0.0.0.0:9000 --issuer http://kit:9000/api/modules --target http://module:8080 \
#     --manifest http://module:8080/kn-module.json --report /out/report.json

FROM rust:1.99.1-alpine@sha256:7e9e2d068a107a2adafd19930011178d14a78326053cd4c3a9f7ad3fd049557d AS build
WORKDIR /src
COPY . .
# The target cache is locked for the whole build-and-copy step, and every input is touched first,
# so a cache another branch wrote can never supply a stale binary (CLAUDE.md → Image cache
# integrity).
RUN --mount=type=cache,id=kn-conformance-cargo-registry,target=/usr/local/cargo/registry,sharing=locked \
    --mount=type=cache,id=kn-conformance-cargo-git,target=/usr/local/cargo/git,sharing=locked \
    --mount=type=cache,id=kn-conformance-target,target=/src/target,sharing=locked \
    set -eu; \
    find . -path './target' -prune -o -type f -exec touch {} +; \
    cargo build --release --locked -p kn-conformance --bin kn-conformance \
    && cp target/release/kn-conformance /kn-conformance

FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
COPY --from=build /kn-conformance /usr/local/bin/kn-conformance
USER 65532:65532
EXPOSE 9000
ENTRYPOINT ["/usr/local/bin/kn-conformance"]
