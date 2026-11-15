# Build context: the repository root (see compose.yaml). Two stages: a Rust build of the server
# binaries with the uapkic C library, then a slim runtime image holding the binaries, openssl for the
# development TLS certificate, and the env preparation script.

FROM rust:1.99-bookworm AS build
RUN apt-get update \
 && apt-get install -y --no-install-recommends cmake clang libclang-dev \
 && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY third_party/uapki ./third_party/uapki
RUN cargo build --release -p server --bins \
 && strip target/release/mail-server

FROM debian:bookworm-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends openssl ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && useradd --system --uid 10001 --create-home mailsrv
COPY --from=build /src/target/release/mail-server /usr/local/bin/
COPY crates/server/prepare-env.sh /usr/local/bin/prepare-env
RUN chmod 0755 /usr/local/bin/prepare-env && mkdir /env && chown mailsrv:mailsrv /env
USER mailsrv
VOLUME /env
EXPOSE 8443
CMD ["mail-server", "/env/mail-server.toml"]
