#!/bin/sh
# Build praesul.bpf.o inside a Linux container (requires Docker).
# The container reads /sys/kernel/btf/vmlinux to generate vmlinux.h for CO-RE.
set -eu
cd "$(dirname "$0")"
docker build -q -t praesul-ebpf-builder -f Dockerfile .
ARCH="${ARCH:-x86}"
docker run --rm -e ARCH="$ARCH" -v "$PWD:/src" -w /src praesul-ebpf-builder sh -c '
  set -eu
  bpftool btf dump file /sys/kernel/btf/vmlinux format c > vmlinux.h
  clang -g -O2 -target bpf -D__TARGET_ARCH_${ARCH} -I. -c praesul.bpf.c -o praesul.bpf.o
  llvm-strip -g praesul.bpf.o 2>/dev/null || true
'
ls -lh praesul.bpf.o
