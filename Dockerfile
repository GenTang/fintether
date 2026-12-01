FROM rust:1-bookworm AS builder
WORKDIR /app
COPY . .
RUN cargo build --release -p fintether-server --bin fintether-gateway \
    && cargo build --release -p fintetherd --bin fintetherd \
    && cargo build --release -p fintether-cli --bin fintether-cli

FROM debian:bookworm-slim AS runtime-base
COPY --from=builder /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt

FROM runtime-base AS gateway
RUN apt-get update && apt-get install -y --no-install-recommends openssl && rm -rf /var/lib/apt/lists/*
COPY --from=builder /app/target/release/fintether-gateway /usr/local/bin/
COPY scripts/gen-test-tls.sh /scripts/gen-test-tls.sh
COPY scripts/docker-gateway.sh /scripts/docker-gateway.sh
RUN chmod +x /scripts/gen-test-tls.sh /scripts/docker-gateway.sh
ENV FINTETHER_DATA_DIR=/var/lib/fintether
EXPOSE 8787 8788 8789
ENTRYPOINT ["/scripts/docker-gateway.sh"]

FROM runtime-base AS tools
RUN apt-get update && apt-get install -y --no-install-recommends jq openssl ca-certificates && rm -rf /var/lib/apt/lists/*
COPY --from=builder /app/target/release/fintether-cli /usr/local/bin/
COPY scripts/docker-init.sh /scripts/docker-init.sh
RUN chmod +x /scripts/docker-init.sh

FROM runtime-base AS fintetherd
COPY --from=builder /app/target/release/fintetherd /usr/local/bin/
COPY scripts/docker-fintetherd.sh /scripts/docker-fintetherd.sh
RUN chmod +x /scripts/docker-fintetherd.sh

FROM runtime-base AS e2e
RUN apt-get update && apt-get install -y --no-install-recommends jq curl ca-certificates && rm -rf /var/lib/apt/lists/*
COPY --from=builder /app/target/release/fintether-cli /usr/local/bin/
COPY scripts/docker-e2e.sh /scripts/docker-e2e.sh
RUN chmod +x /scripts/docker-e2e.sh