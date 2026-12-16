#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
echo "[RUSTMP] Building local server and RustMP Control..."
cargo build --locked -p rustmp-server -p rustmp-control
echo "[RUSTMP] Opening local control panel..."
./target/debug/rustmp-control
