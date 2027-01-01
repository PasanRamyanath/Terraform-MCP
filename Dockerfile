# Stage 1: Prepare cargo-chef recipe
FROM lukemathwalker/cargo-chef:latest-rust-1.89-slim-bookworm AS chef
WORKDIR /app

FROM chef AS planner
COPY Cargo.toml Cargo.lock* ./
COPY src ./src
RUN cargo chef prepare --recipe-path recipe.json

# Stage 2: Cache dependencies & build release binary
FROM chef AS builder
COPY --from=planner /app/recipe.json recipe.json
RUN cargo chef cook --release --recipe-path recipe.json
COPY Cargo.toml Cargo.lock* ./
COPY src ./src
RUN cargo build --release --bin terraform-mcp-rs

# Stage 3: Ultra-lean runtime image
FROM debian:bookworm-slim AS runtime
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates curl git \
    && rm -rf /var/lib/apt/lists/* \
    && useradd -m -u 10001 mcp

WORKDIR /app
COPY --from=builder /app/target/release/terraform-mcp-rs /usr/local/bin/terraform-mcp-rs
RUN mkdir -p /workspace /tmp/tfmcp && chown -R mcp:mcp /workspace /tmp/tfmcp

USER mcp
ENV TERRAFORM_DIR=/workspace
ENV PORT=8082
EXPOSE 8082

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD curl -fsS "http://127.0.0.1:${PORT:-8082}/health" || exit 1

CMD ["sh", "-c", "terraform-mcp-rs --transport http --host 0.0.0.0 --port ${PORT:-8082}"]
