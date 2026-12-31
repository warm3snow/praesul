CLANG ?= clang
BPFTOOL ?= bpftool
ARCH ?= x86

.PHONY: all container clean

all: praesul.bpf.o

# Build praesul.bpf.o inside a Linux container (requires Docker).
container:
	./build-in-container.sh

vmlinux.h:
	$(BPFTOOL) btf dump file /sys/kernel/btf/vmlinux format c > vmlinux.h

praesul.bpf.o: praesul.bpf.c vmlinux.h
	$(CLANG) -g -O2 -target bpf -D__TARGET_ARCH_$(ARCH) -I. -c $< -o $@

clean:
	rm -f praesul.bpf.o vmlinux.h
