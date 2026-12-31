# Builds praesul.bpf.o in a Linux container with BTF from the running kernel.
FROM alpine:3.20
RUN apk add --no-cache clang llvm libbpf-dev bpftool make
WORKDIR /src
