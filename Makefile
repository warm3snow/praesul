VERSION ?= 0.5.0
LDFLAGS := -s -w -X github.com/warm3snow/praesul/pkg/version.Version=$(VERSION)
BIN := bin

.PHONY: all build test bench baseline-linux vet fmt clean ebpf docker

all: build

build:
	@mkdir -p $(BIN)
	go build -ldflags "$(LDFLAGS)" -o $(BIN)/praesul ./cmd/praesul
	go build -ldflags "$(LDFLAGS)" -o $(BIN)/praesul-preflight ./cmd/praesul-preflight
	go build -ldflags "$(LDFLAGS)" -o $(BIN)/praesul-runtime ./cmd/praesul-runtime

test:
	go test ./...

bench:
	go test -run '^$$' -bench . -benchmem ./pkg/preflight ./pkg/runtime ./pkg/runtime/tap ./pkg/runtime/agent ./pkg/runtime/detect

baseline-linux:
	./scripts/baseline.sh

vet:
	go vet ./...

fmt:
	gofmt -w cmd pkg

# Rebuild the eBPF object inside a Linux container (requires Docker).
ebpf:
	$(MAKE) -C pkg/runtime/collector/ebpf container

docker:
	docker build -f deploy/Dockerfile -t praesul:$(VERSION) .

clean:
	rm -rf $(BIN)
