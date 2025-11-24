#!/bin/bash
set -e

echo "=== Rust Firmador DTE SV Comparison Tool ==="

# Check for Go
if command -v go &> /dev/null; then
    echo "[INFO] Go found. Generating fresh test data..."
    (cd go && go run cmd/compare/main.go)
    echo "[INFO] Go JWS generated at go/go.jws"
elif command -v docker &> /dev/null; then
    echo "[INFO] Go not found, but Docker is available. Using Docker to run Go..."
    # Run Go inside a container, mounting the current directory
    # We use golang:alpine for a small image
    docker run --rm -v "$PWD/go":/app -w /app golang:alpine go run cmd/compare/main.go
    echo "[INFO] Go JWS generated at go/go.jws (via Docker)"
else
    echo "[WARN] Go not found in PATH and Docker not available."
    echo "       Skipping Go generation step."
    echo "       If you have 'private_key.pem' and 'go.jws' from a previous run, the test will use them."
    echo "       Otherwise, the comparison test will be skipped."
fi

# Copy generated files to Rust directory for testing
if [ -f go/private_key.pem ]; then
    cp go/private_key.pem rust/
fi
if [ -f go/go.jws ]; then
    cp go/go.jws rust/
fi

echo ""
echo "=== Running Rust Comparison Test ==="
(cd rust && cargo test --test compare_test -- --nocapture)

echo ""
echo "=== Running Rust Signing Example ==="
(cd rust && cargo run --example sign_dte)
