# syntax=docker/dockerfile:1
#
# The conformance kit's image (kn-dev spec p4/10 C27, D4): a static musl binary on distroless, no
# shell, a non-root user. It holds no key: the kit generates its signing keys at start.
#
# The binary is a member of the kn-sdk-rust workspace and has no private dependency, so the build
# context is the repository root:
#
#   docker build -f crates/kn-conformance/Dockerfile -t kn-conformance .
#
# Dockerfile.dockerignore beside this file keeps target/ and .git out of that context.
#
#   docker run --rm --network <the module's network> -v "$PWD/out:/out" kn-conformance run \
#     --listen 0.0.0.0:9000 --issuer http://kit:9000/api/modules --target http://module:8080 \
#     --manifest http://module:8080/kn-module.json --report /out/report.json

FROM rust:1.99.1-alpine@sha256:7e9e2d068a107a2adafd19930011178d14a78326053cd4c3a9f7ad3fd049557d AS build
WORKDIR /src
COPY . .
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target,sharing=locked \
    set -eu; \
    find . -path './target' -prune -o -type f -exec touch {} +; \
    cargo build --release --locked -p kn-conformance --bin kn-conformance \
    && cp target/release/kn-conformance /kn-conformance

FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
COPY --from=build /kn-conformance /usr/local/bin/kn-conformance
USER 65532:65532
EXPOSE 9000
ENTRYPOINT ["/usr/local/bin/kn-conformance"]
