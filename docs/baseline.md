# Baseline Results

Baseline for the Preflight Engine and Runtime Engine on Linux. The numbers are a
reference point for later optimization, not a capacity guarantee.

## Environment

- Container: `golang:1.24` (Debian bookworm), Linux 6.6.96 x86_64
- Go: `go1.24.13 linux/amd64`
- Docker: Desktop on macOS, Intel i7-9750H, container limited to `--cpus=2`
- Command: `./scripts/baseline.sh` (or `make baseline-linux`)
- Benchtime: `1s`, `-count=3`, median reported below

All functional tests passed in the container:

- `go test ./pkg/preflight/...`
- `go test ./pkg/runtime/... ./pkg/store/...`

## Preflight Engine

| Benchmark | Workload | Median | Throughput | Allocations |
|---|---|---|---|---|
| `BenchmarkPreflightMCPConfigScan` | 24 MCP servers config, sync `Engine.Run` (scan + admission + store) | 4.01 ms/scan (3.54–4.24 ms) | ~249 scans/s | 143 KB/op, 1228 allocs/op |
| `BenchmarkPreflightSkillScan` | 1 `SKILL.md` + 8 shell scripts, sync `Engine.Run` | 2.51 ms/scan (2.50–2.71 ms) | ~399 scans/s | 60.6 KB/op, 498 allocs/op |
| `BenchmarkPreflightAsyncQueue` | 32 MCP scans per op, 4 workers, queue 1024 | 106.5 ms per 32 scans (105.2–110.1 ms) | ~300 scans/s (291–304) | 3.4 MB/op, 37.3k allocs/op |

Notes:

- Sync scans include finding persistence and passport issuance (in-memory SQLite).
- Async throughput is currently bounded by SQLite's single writer plus the
  benchmark's 200 µs completion polling; it is a baseline for comparing a
  PostgreSQL/queue backend later.

## Runtime Engine

| Benchmark | Workload | Median | Throughput | Allocations |
|---|---|---|---|---|
| `BenchmarkRuntimeIngestMixed` | 32-event batch (exec/file/net/LLM, one risky file open), attribution + detection + evidence + SQLite | 7.31 ms/batch (7.07–8.18 ms) | ~4.4k events/s (3.9k–4.5k) | 332 KB/op, 3624 allocs/op |
| `BenchmarkTapStreaming` | Loopback HTTP proxy, 20 flushed SSE chunks, full response read | 2.64 ms/req (2.64–2.69 ms) | ~379 req/s, ~0.50 MB/s | 72.9 KB/op, 543 allocs/op |
| `BenchmarkSpoolEnqueueReplay` | 16-event batch JSON marshal + atomic file write + replay read | 339 µs/batch (305–349 µs) | ~47k events/s (46k–52k) | 25.1 KB/op, 393 allocs/op |
| `BenchmarkDetectorEvaluate` | 6-event loop over built-in rules (dedupe disabled) | 205 µs/loop (204–205 µs) | ~29k events/s (29.2k–29.5k) | 3.6 KB/op, 38 allocs/op |

Notes:

- `BenchmarkRuntimeIngestMixed` covers the full runtime pipeline with SQLite
  persistence; evidence packages are per-session and stay small (32 records).
- `BenchmarkTapStreaming` includes loopback HTTP overhead and measures the
  complete request/response cycle, not time-to-first-token separately.
- Live eBPF loading is not included in this baseline; it requires a privileged
  Linux container (`--privileged` or `CAP_BPF`/`CAP_PERFMON`) and is tested
  separately.
