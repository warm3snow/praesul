#!/usr/bin/env bash
# Run Preflight and Runtime functional tests + benchmarks on Linux in Docker.
# Usage: scripts/baseline.sh [image]   (default: golang:1.24)
set -euo pipefail

IMAGE="${1:-golang:1.24}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

docker run --rm \
  --cpus=2 \
  -v "$ROOT:/src" \
  -w /src \
  -e GOPROXY="${GOPROXY:-https://goproxy.cn,direct}" \
  "$IMAGE" \
  bash -lc '
    set -euo pipefail
    echo "== environment =="
    go version
    uname -a

    echo "== preflight tests =="
    go test ./pkg/preflight/...

    echo "== runtime tests =="
    go test ./pkg/runtime/... ./pkg/store/...

    echo "== preflight baseline =="
    go test -run "^$" -bench . -benchmem -benchtime=1s -count=3 ./pkg/preflight

    echo "== runtime baseline =="
    go test -run "^$" -bench . -benchmem -benchtime=1s -count=3 \
      ./pkg/runtime ./pkg/runtime/tap ./pkg/runtime/agent ./pkg/runtime/detect
  '
