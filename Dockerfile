FROM rust:1.82-bookworm AS builder
WORKDIR /build
COPY Cargo.toml Cargo.lock* ./
COPY src ./src
RUN cargo build --release --locked

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/*
COPY --from=builder /build/target/release/netsecops /usr/local/bin/netsecops
WORKDIR /app
EXPOSE 8787
ENTRYPOINT ["netsecops"]
CMD ["server", "run", "--host", "0.0.0.0", "--port", "8787"]
