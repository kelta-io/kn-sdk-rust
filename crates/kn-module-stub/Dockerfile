# syntax=docker/dockerfile:1
#
# The conformance stub's image (kn-dev spec p4/10 C1, C2, C33): a static musl binary on distroless,
# no shell, a non-root user, its installs on the volume /var/lib/kn-module-stub.
#
# The binary is a member of the kn-sdk-rust workspace and has no private dependency, so the build
# context is the repository root:
#
#   docker build -f crates/kn-module-stub/Dockerfile -t kn-module-stub .
#
# Dockerfile.dockerignore beside this file keeps target/ and .git out of that context.
#
#   docker run --rm -p 127.0.0.1:8080:8080 -v kn-module-stub:/var/lib/kn-module-stub \
#     -e KN_MODULE_ISSUER=… -e KN_MODULE_BASE_URL=… kn-module-stub

FROM rust:1.99.1-alpine@sha256:7e9e2d068a107a2adafd19930011178d14a78326053cd4c3a9f7ad3fd049557d AS build
WORKDIR /src
COPY . .
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target,sharing=locked \
    set -eu; \
    find . -path './target' -prune -o -type f -exec touch {} +; \
    cargo build --release --locked -p kn-module-stub --bin kn-module-stub \
    && cp target/release/kn-module-stub /kn-module-stub \
    && mkdir -p /state

FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
COPY --from=build /kn-module-stub /usr/local/bin/kn-module-stub
# The install store (C21, C33): owned by distroless's nonroot user (65532), mounted as a volume.
COPY --from=build --chown=65532:65532 /state /var/lib/kn-module-stub
VOLUME ["/var/lib/kn-module-stub"]
USER 65532:65532
EXPOSE 8080 8081
ENTRYPOINT ["/usr/local/bin/kn-module-stub"]
