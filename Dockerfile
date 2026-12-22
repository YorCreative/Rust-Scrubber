FROM rust:1.100-slim
RUN rustup component add rustfmt clippy
WORKDIR /workspace
