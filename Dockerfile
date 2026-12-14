FROM rust:1.86-bookworm AS build
WORKDIR /app
COPY Cargo.toml Cargo.lock ./
COPY web web
COPY src src
RUN cargo build --release --locked

FROM debian:bookworm-slim
RUN mkdir /data && chown 65532:65532 /data
COPY --from=build /app/target/release/keydock /usr/local/bin/keydock
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/keydock"]
CMD ["serve", "/trust.json", "/data/keydock.db", "--listen", "0.0.0.0:8787"]
