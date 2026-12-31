# Praesul Architecture

Praesul is an **agent security lifecycle platform**. It combines two engines that share one identity and data model:

- **Preflight Engine** answers *"is this agent safe to launch?"* — point-in-time checks, admission and a signed Agent Passport.
- **Runtime Engine** answers *"what is this agent actually doing, and should we respond?"* — continuous collection, session attribution, detection, HITL and evidence.

The two engines are independent binaries/packages and can be deployed separately. The Core API and store correlate their results through a shared `agent_id` (plus `agent_version`).

## Components

```
cmd/praesul              Core API + both engines (all-in-one) + CLI (`preflight scan`)
cmd/praesul-preflight    Preflight Engine standalone HTTP service
cmd/praesul-runtime      Runtime Engine standalone service or host agent
                         (--core-url forwarding, --ebpf Linux tracepoints, --tap LLM proxy)

pkg/model                Unified data model (agents, versions, scans, findings, passports,
                         sessions, events, alerts, approvals, evidence, inventory)
pkg/store                GORM store: SQLite (dev/tests, pure-Go) / PostgreSQL (prod)
pkg/core/api             HTTP control plane (agents, preflight, runtime, approvals, metrics)
pkg/core/watch           Interactive terminal dashboards for both engines (Preflight/Runtime watch)
pkg/preflight            Engine orchestration, admission gate, SARIF
  ├── agent              Black-box red-team scanner (OpenAI-compatible API)
  ├── mcp                MCP config/source/live-server scanner
  ├── skill              SKILL.md + script capability scanner
  ├── model              Model jailbreak evaluation
  ├── infra              AI infrastructure fingerprint/CVE scanner
  ├── admission          Policy → risk score → verdict
  ├── sarif              SARIF 2.1.0 export
  └── internal/scanutil  Shared regex/file scanning helpers
pkg/runtime              Engine pipeline (ingest → detect → respond → evidence)
  ├── attribution        Process-tree/session tracker, shadow detection
  ├── collector          Process collector (procfs/ps), Linux eBPF collector
  ├── tap                OpenAI-compatible LLM reverse proxy tap
  ├── detect             Built-in + YAML rules, stateful correlation rules
  ├── response           Observe/enforce policy, HITL decisions
  ├── evidence           Per-session SHA-256 hash chain
  ├── inventory          Runtime fingerprint aggregation
  └── agent              Runner wiring collectors/tap to local engine or remote core
```

## Preflight data flow

1. `POST /api/v1/preflight/scans` (or `/agents/{id}/preflight`) creates a `ScanRun`. Synchronous by default; `?async=true` queues it (`status=queued`) for the bounded worker pool and returns 202. Each scan has a per-task timeout; scan options are redacted before persistence.
2. The selected scanner runs:
   - `agent` / `model`: probes an OpenAI-compatible endpoint, evaluates canaries/keywords.
   - `mcp`: parses JSON config, walks source files, or performs MCP `initialize` + `tools/list`.
   - `skill`: parses `SKILL.md` frontmatter and scans scripts for dangerous behavior and capability mismatch.
   - `infra`: probes root + known endpoints, fingerprints products, matches advisory versions.
   - `bundle`: selects scanners based on target type (URL → agent+model+infra; directory → mcp+skill; `.json` → mcp).
3. Findings are normalized (`source=preflight`, `engine=<module>`, `scan_run_id`, `status=open`).
4. The admission policy computes counts, a capped 0-100 risk score and a verdict.
5. Findings, the completed `ScanRun`, and (when `agent_id` is set) an `AgentPassport` with a SHA-256 digest are persisted.

## Runtime data flow

1. Collectors emit events:
   - Process collector: `proc.exec` / `proc.exit` from snapshot diffs.
   - Linux eBPF collector: exec/openat/connect/exit tracepoints → `proc.exec`, `file.open`/`file.write`, `net.connect`, `proc.exit`.
   - LLM tap proxy: `llm.request` / `llm.response` with model, prompt, response, tool calls, usage, and optional `session_id`/`agent` headers.
   - External sensors can POST events to `/api/v1/runtime/ingest`.
2. Attribution (`pkg/runtime/attribution`) maps PID → session:
   - Matching agent signature starts a session rooted at that PID.
   - Child processes inherit the parent session via PID/PPID tracking.
   - Registered agents (`store.FindAgentByName`) bind `agent_id`; unregistered agents are marked `shadow=true`.
   - Named LLM clients (from proxy headers) get deduplicated sessions per host+name.
   - Root process exit closes the session; idle sessions are reaped after the TTL (`--session-ttl`, default 30m) to recover lost exit events.
3. Detection (`pkg/runtime/detect`) evaluates regex rules on event fields plus stateful rules:
   - `RT-LLM-004` when a shadow session makes an LLM request.
   - `RT-CHAIN-001` when a shell/network exec follows LLM interaction in the same session.
4. Detection supports per-rule allowlists and a dedupe window (`--dedupe-window`, default 60s) to suppress repeated alerts for the same rule/session/target.
5. Response (`pkg/runtime/response`) decides `alert`, `require_approval` (HITL) or `block` (enforce mode). Blocking records a `policy.deny` event; an optional enforcer (`--enforce-process freeze|kill`) performs a real process action and records `policy.enforce`.
6. The engine persists events, session updates, alerts, runtime findings (same `Finding` model with `source=runtime`), approvals, and appends every attributed event to a per-session hash-chained `EvidencePackage`.
7. Remote agents forward events to `/api/v1/runtime/ingest`; when core is unreachable they spool batches to a local disk FIFO and replay them on recovery.

## Correlation model

```
Agent (1) ──< AgentVersion (n)
   │
   ├──< ScanRun ──< Finding (source=preflight)
   ├──< Passport (latest verdict, risk score, digest)
   └──< Session ──< Event ──< EvidenceRecord
                     │
                     └──< Alert ──< Approval
```

`Finding` is unified: preflight and runtime findings are queryable together via `GET /api/v1/findings?agent_id=...` or `/agents/{id}/findings`.

## Deployment modes

| Mode | Components | Use |
|---|---|---|
| All-in-one | `praesul serve` | Dev/demo, single node; optionally `--collect`, `--ebpf`, `--tap` |
| Split control plane | `praesul-preflight` + `praesul-runtime` | Independent scaling of engines |
| Forwarding agents | `praesul-runtime --core-url http://core:8080` | Host agents send events to a central core; core runs `praesul serve` |
| Container | `deploy/Dockerfile`, `deploy/docker-compose.yml` | Core + preflight + runtime demo |

For host-level process visibility, run `praesul-runtime` directly on the host (or privileged with `--ebpf` on Linux); a container only sees its own process namespace.

## Design decisions and limits

- **Observe-first**: default response policy never blocks; critical alerts open HITL approvals.
- **Store**: GORM with SQLite (pure-Go driver) for dev/tests and PostgreSQL for production; events are batch-inserted idempotently. ClickHouse as an optional event backend is not implemented yet.
- **LLM tap**: reverse proxy streams responses (including SSE) through to the client while capturing a bounded copy incrementally. It captures the common OpenAI chat-completions shape; Anthropic-style APIs can be added as additional parsers.
- **Agent forwarding**: disk spool with bounded batch count; replay is FIFO and stops on the first failure to preserve ordering.
- **Preflight async queue**: bounded worker pool + queue; queue overflow returns `ErrQueueFull` (HTTP 503) and records a failed run. Per-scan timeout defaults to 5m.
- **Enforcement**: opt-in process freeze/kill; default remains observe-first with HITL.
- **eBPF**: CO-RE object built against BTF in Docker; requires root/CAP_BPF; x86_64 prebuilt.
- **Dependencies**: `gopkg.in/yaml.v3`, `github.com/cilium/ebpf`, `golang.org/x/sys`, `gorm.io/gorm` with SQLite/PostgreSQL drivers.

## Roadmap

1. ClickHouse event backend, multi-tenant RBAC, OIDC auth, HA leadership.
2. Kubernetes metadata enrichment (cgroup → pod/namespace/container).
3. TLS uprobe capture for LLM traffic without proxy (AgentSight-style).
4. Agent identity/delegation (OAuth token exchange, SPIFFE, ReBAC), MCP/A2A gateway.
5. OPA/CEL policy engine, console UI, evidence bundle export/signing.
