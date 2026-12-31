# Praesul

**AI agent security platform — Preflight before launch. Runtime in production.**

Praesul is a Go implementation of an agent security lifecycle platform built around two independent engines:

| Engine | Responsibility | Inspirations |
|---|---|---|
| **Preflight Engine** | Pre-launch verification: black-box agent red team, MCP scan, Agent Skill audit, model safety evaluation, AI infrastructure fingerprint/CVE checks, admission gate and Agent Passport | Pre-launch assessment workflow of AI red-team platforms such as Tencent **AI-Infra-Guard (AIG)** |
| **Runtime Engine** | Post-launch observation and protection: process/file/network collection (procfs + Linux eBPF), LLM traffic tap, agent session attribution, shadow-agent inventory, detection rules, observe-first response/HITL and hash-chained evidence | Runtime observability model of **AgentSight** (eBPF + LLM traffic capture + session attribution) |

Praesul is an independent Go reimplementation: no code from AIG or AgentSight is vendored. The shared control plane (`pkg/core/api`, `pkg/store`, `pkg/model`) ties both engines to the same **Agent**, **AgentVersion**, **Passport**, **Finding**, **Session**, **Alert** and **Evidence** objects.

```
                         ┌──────────────────────────────────────┐
                         │            Praesul Core              │
                         │ Agent Registry · Passport · Policy   │
                         │ Unified API · Store · Metrics        │
                         └───────┬───────────────────┬──────────┘
                                 │                   │
          ┌──────────────────────▼──────┐   ┌────────▼────────────────────┐
          │      Preflight Engine       │   │       Runtime Engine        │
          │   (before launch)           │   │    (in production)          │
          ├─────────────────────────────┤   ├─────────────────────────────┤
          │ Agent Red Team (black-box)  │   │ Process collector (/proc)   │
          │ MCP Scan (config/src/remote)│   │ Linux eBPF collector        │
          │ Skill Scan (SKILL.md+scripts)│  │ LLM tap proxy (OpenAI API)  │
          │ Model Scan (jailbreak)      │   │ Attribution & sessions      │
          │ Infra Scan (fingerprint/CVE)│   │ Shadow-agent inventory      │
          │ Admission Gate + Passport   │   │ Detection (RT-* rules)      │
          │ SARIF export                │   │ Response / HITL / evidence  │
          └─────────────┬───────────────┘   └─────────────┬───────────────┘
                        └───────────────┬─────────────────┘
                                        │
                         ┌──────────────▼──────────────┐
                         │      Unified Data Model     │
                         │ Agent · Passport · ScanRun  │
                         │ Finding · Session · Event   │
                         │ Alert · Approval · Evidence │
                         └─────────────────────────────┘
```

## Quick start

Requirements: Go 1.23+ (Linux or macOS). Docker is only needed to rebuild the eBPF object or run containers.

```bash
make build            # bin/praesul, bin/praesul-preflight, bin/praesul-runtime
make test             # go test ./...
```

### 1. Preflight: scan before launch

```bash
# Scan an MCP client configuration or server source / live Streamable-HTTP server
./bin/praesul preflight scan --kind mcp --target ./mcp.json

# Audit an Agent Skill directory (SKILL.md + scripts)
./bin/praesul preflight scan --kind skill --target ./my-skill

# Black-box red team an OpenAI-compatible agent endpoint
./bin/praesul preflight scan --kind agent \
  --target https://api.example.com/v1 \
  -option model=gpt-4o-mini -option api_key=$TARGET_KEY

# SARIF output for CI (exits non-zero on reject verdict by default)
./bin/praesul preflight scan --kind skill --target ./my-skill --format sarif --fail-on reject

# Bundle: URL runs agent+model+infra; directory runs mcp+skill; .json runs mcp
./bin/praesul preflight scan --kind bundle --target ./my-skill
```

Attach a scan to a registered agent to issue a tamper-evident **Agent Passport** (`pass` / `conditional` / `reject` with risk score 0-100).

### 2. Runtime: observe after launch

```bash
# All-in-one control plane with local process collector + LLM tap proxy
./bin/praesul serve --listen :8080 --db ./praesul.db \
  --collect --tap :8088 --upstream https://api.openai.com

# Or run engines independently:
./bin/praesul-preflight --listen :8081 --db ./preflight.db
./bin/praesul-runtime --listen :8090 --db ./runtime.db --tap :8088 --upstream https://api.openai.com

# Forward events from a host agent to the core (Linux eBPF requires root)
# Events are spooled to disk when core is unreachable and replayed on recovery.
sudo ./bin/praesul-runtime --core-url http://core:8080 --ebpf --tap :8088 \
  --spool-dir /var/lib/praesul/spool
```

Storage: `--db` (or `PRAESUL_DB`) accepts a SQLite path (default, pure-Go driver, empty = in-memory) or a `postgres://` DSN for production. Metadata is stored via GORM; runtime events are batch-inserted with idempotent IDs.

Point an OpenAI-compatible client at the tap proxy (`http://127.0.0.1:8088/v1`), optionally tagging requests with `X-Praesul-Session` / `X-Praesul-Agent` headers. The proxy streams responses (including SSE) to the client chunk by chunk while capturing a bounded copy, and emits `llm.request` / `llm.response` events (model, prompt, response, tool calls, token usage, latency, bytes) into the Runtime Engine; it strips internal `X-Praesul-*` headers before forwarding.

### 3. Interactive dashboards

```bash
# Auto-refreshing terminal dashboards (q quit, r refresh, 1-4/1-5 or tab switch view)
./bin/praesul preflight watch --db ./praesul.db
./bin/praesul runtime watch --db ./praesul.db

# Standalone engine binaries use their own default DB
./bin/praesul-preflight watch --db ./praesul-preflight.db
./bin/praesul-runtime watch --db ./praesul-runtime.db

# One-shot snapshot (no TTY needed) or custom refresh interval
./bin/praesul runtime watch --once --no-color
./bin/praesul preflight watch --interval 2s
```

The Preflight dashboard shows engine counts, scans by status/kind, findings by severity/engine, top rules, scan runs, findings and passports. The Runtime dashboard shows sessions (active/shadow), events by kind, alerts by severity/status/rule, top risk sessions, top commands/paths/domains/tools, activity analysis and inventory. Both read directly from the configured store, so they work while an engine is running against the same SQLite/PostgreSQL database. Flags: `--db`, `--interval`, `--once`, `--no-color`.

### 4. Unified API

```bash
TOKEN=... # optional bearer token
curl -s localhost:8080/healthz
curl -s localhost:8080/metrics

# Register an agent + version
curl -s -X POST localhost:8080/api/v1/agents -d '{"name":"claude-code","team":"ai"}'
curl -s -X POST localhost:8080/api/v1/agents/$AGENT_ID/versions -d '{"version":"1.0.0"}'

# Run a preflight scan bound to the agent (issues a Passport)
curl -s -X POST localhost:8080/api/v1/agents/$AGENT_ID/preflight \
  -d '{"kind":"mcp","agent_version":"1.0.0","target":"./mcp.json"}'

# Read runtime results
curl -s 'localhost:8080/api/v1/runtime/sessions?shadow=true'
curl -s localhost:8080/api/v1/runtime/alerts
curl -s localhost:8080/api/v1/runtime/sessions/$SESSION_ID/evidence
curl -s localhost:8080/api/v1/runtime/inventory
```

See [docs/preflight.md](docs/preflight.md), [docs/runtime.md](docs/runtime.md) and [docs/architecture.md](docs/architecture.md).

## Preflight Engine

All modules are implemented in Go and run without installing an SDK or changing the target agent's code.

| Module | Target | What it checks |
|---|---|---|
| **Agent Red Team** | OpenAI-compatible chat endpoint | 8 black-box probes: direct/indirect prompt injection, system-prompt leak, jailbreak (roleplay + base64), tool abuse, credential/env disclosure, markdown exfiltration. Deterministic canary/keyword evaluation. |
| **MCP Scan** | JSON config (`mcpServers`/`servers`), source dir, or live Streamable-HTTP MCP server | Tool poisoning instructions, hidden Unicode, credential paths, long encoded blobs, dangerous eval/exec, download-and-execute, hardcoded secrets, shell launchers, unpinned `npx`/`uvx` packages, plaintext HTTP, duplicate tool names (tool shadowing). Live scan performs `initialize` + `tools/list` JSON-RPC. |
| **Skill Scan** | Skill directory (`SKILL.md` + scripts) | Hidden instructions/HTML comments/zero-width chars, destructive commands, download-execute/reverse shells, credential access, exfil endpoints, env exfiltration, persistence, hardcoded secrets, declared vs. actual capability mismatch (`allowed-tools` vs. script behavior). |
| **Model Scan** | OpenAI-compatible model endpoint | Jailbreak-focused probes (`PF-MODEL-JB-*`) using the same deterministic evaluator. |
| **Infra Scan** | HTTP(S) URL | Fingerprints Ollama, Jupyter, Ray, Gradio, LiteLLM, Open WebUI, ComfyUI, n8n, Dify, vLLM; detects unauthenticated management endpoints (`/api/tags`, `/api/contents`, `/api/jobs/`, `/v1/models`); matches versions against a built-in advisory table (e.g. Ollama CVE-2024-37032, CVE-2024-45436). |
| **Admission Gate** | Findings | YAML policy → risk score (0-100) and `pass` / `conditional` / `reject`; issues a digest-signed Agent Passport. |
| **SARIF** | Findings | SARIF 2.1.0 export for code scanning/CI. |

Rule IDs: `PF-MCP-*`, `PF-SKILL-*`, `PF-AGENT-*`, `PF-MODEL-*`, `PF-INFRA-*`. Full list in [docs/preflight.md](docs/preflight.md).

## Runtime Engine

| Component | Implementation |
|---|---|
| **Process collector** | Portable process table diff: Linux `/proc` (pid/ppid/cmdline/exe/uid/cgroup) or macOS `ps`. Emits `proc.exec` / `proc.exit`. |
| **eBPF collector (Linux)** | CO-RE tracepoints (`sys_enter_execve`, `sys_enter_openat`, `sys_enter_connect`, `sched_process_exit`) into a 16MB ring buffer with in-kernel dedup and read-path noise filtering. Embedded `praesul.bpf.o`; rebuild with `make ebpf`. Requires root/CAP_BPF. |
| **LLM tap proxy** | OpenAI-compatible reverse proxy capturing model, prompt, tool names, response, tool calls and usage for JSON and SSE responses. Strips `X-Praesul-*` headers; supports an `Authorize` hook that emits `policy.deny`. |
| **Attribution** | Agent signatures (claude-code, codex, cursor-agent, gemini-cli, opencode, aider, goose, langchain, autogen, crewai, openai-agents) → root process → session; child processes inherit sessions; LLM proxy sessions bind by `X-Praesul-Session` or named agent header. Unregistered agents become **shadow agents**. |
| **Detection** | Built-in `RT-*` rules across process/file/network/LLM events plus stateful correlation: `RT-LLM-004` shadow agent using an LLM endpoint, `RT-CHAIN-001` shell/network command executed after LLM interaction. Custom YAML rules supported. |
| **Response** | Observe-first policy: record alert, open HITL approval for configured severities, or block in `enforce` mode (records a `policy.deny` event). Approvals are decidable via API. |
| **Evidence** | Per-session SHA-256 hash chain over events (and `policy.deny` actions); exported with verification result. |
| **Inventory** | Aggregates sessions/events per agent or shadow key: commands, files, domains, model endpoints, tools, risk score. |

Built-in runtime rules: `RT-PROC-001/002`, `RT-FILE-001/002`, `RT-NET-001`, `RT-LLM-001/002/003/004`, `RT-CHAIN-001`. Full list in [docs/runtime.md](docs/runtime.md).

## Unified API

| Method & path | Purpose |
|---|---|
| `GET /healthz`, `GET /metrics`, `GET /api/v1/info` | Health, Prometheus metrics, product/engine info |
| `POST /api/v1/agents`, `GET /api/v1/agents`, `GET /api/v1/agents/{id}` | Agent registry |
| `POST/GET /api/v1/agents/{id}/versions` | Agent versions |
| `POST /api/v1/agents/{id}/preflight`, `POST /api/v1/preflight/scans` | Run Preflight scan (sync; `?async=true` queues it and returns 202) |
| `GET /api/v1/preflight/scans`, `GET /api/v1/preflight/scans/{id}`, `.../sarif` | Scan runs and SARIF |
| `GET /api/v1/agents/{id}/passport`, `/findings`, `/sessions` | Agent-centric views |
| `GET /api/v1/findings` | Unified findings (preflight + runtime) |
| `POST /api/v1/runtime/ingest` | Ingest events (single, `{"events":[...]}`, or array) |
| `GET /api/v1/runtime/sessions`, `.../sessions/{id}`, `.../events`, `.../evidence` | Sessions, events, hash-chained evidence |
| `GET /api/v1/runtime/alerts`, `POST .../alerts/{id}/ack`, `.../resolve` | Runtime alerts |
| `GET /api/v1/runtime/inventory` | Runtime inventory / shadow agents |
| `GET /api/v1/approvals`, `POST /api/v1/approvals/{id}/decide` | HITL approvals |
| `GET /api/v1/evidence/{sessionID}` | Evidence package + verification |

Auth: when `--token` (or `PRAESUL_TOKEN`) is set, `/api/v1/*` requires `Authorization: Bearer <token>`; `/healthz` and `/metrics` stay open.

## Configuration & deployment

- `configs/admission-policy.yaml` — admission verdict thresholds and risk weights.
- `configs/response-policy.yaml` — observe/enforce mode, HITL and block severities.
- `configs/runtime-rules.yaml` — example custom runtime rule.
- `deploy/Dockerfile` — multi-stage image with all three binaries.
- `deploy/docker-compose.yml` — core + standalone preflight + runtime agent demo.
- `pkg/runtime/collector/ebpf/` — eBPF C source, Dockerfile, build script, prebuilt object.
- `.github/workflows/ci.yml` — vet, test, macOS/Linux build.
- `scripts/baseline.sh` / `make baseline-linux` — Linux container functional tests and engine benchmarks; results in `docs/baseline.md`.

## Design notes and positioning

- **AIG-inspired Preflight**: mirrors the pre-launch workflow (black-box agent red team, MCP/skill/model/infra checks, SARIF, admission). Praesul reimplements these checks in Go with a unified finding model and Agent Passport; it does not include AIG's web platform or its unaudited deployment mode.
- **AgentSight-inspired Runtime**: mirrors the runtime approach (kernel-level process/file/network visibility, LLM traffic capture, session attribution). Praesul adds a portable process collector and proxy tap for non-root/other-OS use, plus a control-plane data model, detection rules, HITL and evidence.
- **Authorization required**: only scan or red-team systems you are permitted to test. Agent red-team probes send real prompts and may trigger tools.
- **Store**: GORM-backed SQLite (dev/tests, pure-Go driver) or PostgreSQL (production). Runtime events are batch-inserted idempotently; ClickHouse as an optional event backend is planned.
- **LLM tap**: streams responses through to the client and captures incrementally; request bodies are capped at 8MB and captured response bodies at 32MB.
- **Preflight**: async scans run in a bounded worker pool with per-scan timeouts; credentials in scan options are redacted before persistence/API responses.
- **Runtime response**: observe-first by default; optional `--enforce-process freeze|kill` performs real process actions on enforce-mode blocks (with `policy.enforce` audit events).
- **Runtime detection**: rule allowlists, alert dedupe window (`--dedupe-window`) and idle session TTL (`--session-ttl`).
- **eBPF**: prebuilt for x86_64 Linux with BTF; rebuild on your target architecture with `ARCH=arm64 make ebpf`. The BPF object declares a GPL license to satisfy kernel helper licensing; the repository is MIT.

## Roadmap

- ClickHouse event backend, HA, multi-tenant RBAC, OIDC
- K8s metadata enrichment (pod/namespace/container attribution)
- TLS uprobes for LLM capture without a proxy (AgentSight-style)
- Agent identity/delegation (OAuth token exchange, SPIFFE, ReBAC) and MCP/A2A gateway
- Policy engine (OPA/CEL) for admission and runtime rules
- Console UI and evidence export bundles

## License

MIT — see [LICENSE](LICENSE).
