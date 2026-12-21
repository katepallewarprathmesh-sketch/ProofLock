# Multi-stage Hardened Distroless Build for ProofLock Gate v4.1
FROM golang:1.23-bookworm AS gw-builder
WORKDIR /src
COPY gateway/ ./
RUN go mod tidy && CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/prooflock-gateway ./cmd/prooflock-gate

FROM rust:1.83-bookworm AS parity-builder
WORKDIR /src
COPY kernel-parity-rs/ ./
RUN cargo test && cargo build --release && cp target/release/prooflock-parity /out/prooflock-parity

FROM gcr.io/distroless/cc-debian12:nonroot
WORKDIR /app
COPY --from=gw-builder /out/prooflock-gateway /app/prooflock-gateway
COPY --from=parity-builder /out/prooflock-parity /app/prooflock-parity
# To enable strict-dual on x86-64 Linux, mount or copy artifacts/prooflock_daemon into /app/prooflock_daemon
ENV PROOFLOCK_ENGINE_MODE="parity-only" \
    PROOFLOCK_PARITY_BIN="/app/prooflock-parity" \
    PROOFLOCK_LISTEN_ADDR=":8080" \
    PROOFLOCK_METRICS_ADDR=":9090"
EXPOSE 8080 9090
USER 65532:65532
ENTRYPOINT ["/app/prooflock-gateway"]
