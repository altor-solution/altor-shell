# syntax=docker/dockerfile:1
# altor-server image: a static musl binary on distroless. Build from the repository root:
#   docker build -t altor-server .

# The zigbuild image ships zig + cargo-zigbuild; its bundled rustc is older than the
# workspace's rust-version, so a pinned toolchain is installed on top.
FROM ghcr.io/rust-cross/cargo-zigbuild:0.24.1@sha256:3abe26afb5537ea225c223c6790c1bf056271ef51ea52d2c4e343c569c8f129a AS build
ARG RUST_TOOLCHAIN=1.100.1
RUN rustup toolchain install "$RUST_TOOLCHAIN" --profile minimal --target x86_64-unknown-linux-musl \
 && rustup default "$RUST_TOOLCHAIN"

WORKDIR /src
COPY . .
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo zigbuild --release --locked -p altor-server --target x86_64-unknown-linux-musl \
 && mkdir -p /out/data \
 && cp target/x86_64-unknown-linux-musl/release/altor-server /out/altor-server

# static: no libc, no shell. nonroot = uid 65532.
FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5
COPY --from=build /out/altor-server /altor-server
# Owned by the runtime user so a fresh named volume is writable; a bind mount needs the same owner.
COPY --from=build --chown=65532:65532 /out/data /data
USER 65532:65532
VOLUME /data
EXPOSE 1234
# serve is only the default command, so `docker run <image> init --data /data/altor.db` works.
ENTRYPOINT ["/altor-server"]
CMD ["serve", "--data", "/data/altor.db", "--bind", "0.0.0.0", "--port", "1234"]
