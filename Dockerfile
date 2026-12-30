FROM rust:1-bookworm AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
# `sslx schema` embeds the published JSON Schemas.
COPY schema ./schema
# Cargo.toml declares a bench target, so the manifest needs it to parse.
COPY benches ./benches
RUN cargo build --release --locked

FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=build /src/target/release/sslx /usr/local/bin/sslx
USER nonroot
WORKDIR /work
ENTRYPOINT ["/usr/local/bin/sslx"]
CMD ["--help"]
