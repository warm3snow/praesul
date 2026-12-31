# Praesul

**AI agent security lifecycle platform — Preflight before launch. Runtime in production.**

[Website](https://warm3snow.github.io/praesul/) · [Documentation](docs/) · [Releases](https://github.com/warm3snow/praesul/releases) · [Architecture](docs/architecture.md)

Praesul is an open-source (MIT) Go platform for securing AI agents across their lifecycle. It combines two independent engines on one shared data model:

| Engine | Stage | What it does |
|---|---|---|
| **Preflight Engine** | Before launch | Black-box agent red team, MCP server scan, Agent Skill audit, model safety evaluation, AI infrastructure fingerprint/CVE checks, admission gate and Agent Passport |
| **Runtime Engine** | After launch | Process/file/network collection (procfs + Linux eBPF), streaming LLM traffic tap, agent session attribution, shadow-agent inventory, detection rules, observe-first response/HITL and hash-chained evidence |

Praesul is an independent Go implementation inspired by the pre-launch assessment workflow of Tencent **AI-Infra-Guard (AIG)** and the runtime observability model of **AgentSight**; no code from either project is vendored.

## At a glance

| | |
|---|---|
| **Category** | AI agent security / agent observability / LLM security |
| **Engines** | Preflight Engine, Runtime Engine |
| **Language** | Go (Linux and macOS) |
| **License** | MIT |
| **Storage** | SQLite (default, pure-Go driver) or PostgreSQL via GORM |
| **Interfaces** | CLI, HTTP API, interactive terminal dashboards, Prometheus metrics, SARIF |
| **Intrusion model** | Zero SDK / no agent code changes; optional LLM proxy tap and Linux eBPF |
| **Data model** | Agent, AgentVersion, Passport, ScanRun, Finding, Session, Event, Alert, Approval, Evidence |

## Architecture

```text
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

## Engines

### Preflight Engine

Pre-launch verification with no SDK and no target code changes.

| Module | Target | Checks |
|---|---|---|
| **Agent Red Team** | OpenAI-compatible chat endpoint | 8 deterministic probes: prompt injection, system-prompt leak, jailbreak, tool abuse, credential disclosure, markdown exfiltration |
| **MCP Scan** | MCP config, source tree or live Streamable-HTTP server | Tool poisoning, hidden Unicode, dangerous commands, secrets, shell launchers, unpinned packages, tool shadowing |
| **Skill Scan** | Skill directory (`SKILL.md` + scripts) | Hidden instructions, dangerous commands, credential access, exfiltration, persistence, declared-vs-actual capability mismatch |
| **Model Scan** | OpenAI-compatible model endpoint | Jailbreak-focused probes (`PF-MODEL-*`) |
| **Infra Scan** | HTTP(S) URL | AI service fingerprinting and unauthenticated endpoint/advisory checks |
| **Admission Gate** | Findings | YAML policy → risk score (0–100), `pass` / `conditional` / `reject`, Agent Passport, SARIF export |

Scans can run synchronously or through a bounded async worker queue (`?async=true`), with per-scan timeouts and redacted credentials in persisted scan options.

### Runtime Engine

Post-launch observation, detection and response.

| Component | Implementation |
|---|---|
| **Collectors** | Portable process collector (`/proc` on Linux, `ps` on macOS); Linux eBPF collector for exec/openat/connect/exit tracepoints; LLM tap proxy for OpenAI-compatible JSON/SSE traffic |
| **Attribution** | Agent signatures → process tree → session; child process inheritance; registered-agent binding; shadow agents; named LLM proxy sessions |
| **Detection** | Built-in `RT-*` rules for process/file/network/LLM events, stateful correlation rules, custom YAML rules, per-rule allowlists and alert dedupe |
| **Response** | Observe-first policy: alert, HITL approval, or enforce-mode block; opt-in process enforcement (`--enforce-process freeze|kill`) |
| **Evidence** | Per-session SHA-256 hash chain with verification |
| **Resilience** | Streaming tap passthrough, disk spool with FIFO replay when Core is unreachable, idle session TTL |

## Quick start

Requirements: Go 1.23+ (Linux or macOS). Docker is only needed to rebuild the eBPF object or run containers.

```bash
make build                 # bin/praesul, bin/praesul-preflight, bin/praesul-runtime
./bin/praesul --help       # show commands; every subcommand supports --help
./bin/praesul preflight scan --kind mcp --target ./mcp.json
./bin/praesul serve --db ./praesul.db --collect --tap :8088
./bin/praesul preflight watch --db ./praesul.db
./bin/praesul runtime watch --db ./praesul.db
```

Storage: `--db` (or `PRAESUL_DB`) accepts a SQLite path (default, empty = in-memory) or a `postgres://` DSN. Full flags and examples are in [docs/preflight.md](docs/preflight.md), [docs/runtime.md](docs/runtime.md) and via `--help`.

## CLI

```text
$ praesul --help
Praesul — AI agent security platform
Preflight before launch. Runtime in production.

Usage:
  praesul serve [flags]                  Start the all-in-one control plane
  praesul preflight scan [flags]         Run a Preflight scan (agent|mcp|skill|model|infra|bundle)
  praesul preflight watch [flags]        Interactive Preflight dashboard
  praesul runtime watch [flags]          Interactive Runtime dashboard
  praesul version                        Print version
  praesul help                           Show this help

Run "praesul <command> --help" for command flags.
```

| Command | Purpose |
|---|---|
| `praesul serve` | Core API + both engines in one process |
| `praesul preflight scan` | Run a Preflight scan (JSON or SARIF) |
| `praesul preflight watch` | Interactive Preflight dashboard (auto-refresh; `q` quit, `1-4`/`tab` views) |
| `praesul runtime watch` | Interactive Runtime dashboard (`1-5`/`tab` views: Overview, Sessions, Alerts, Activity, Inventory) |
| `praesul-preflight` | Standalone Preflight engine binary; supports `watch` |
| `praesul-runtime` | Standalone Runtime engine binary; supports `watch` |

Dashboard flags: `--db <dsn>`, `--interval 1s`, `--once`, `--no-color`. Standalone engine binaries use their own default databases (`praesul-preflight.db`, `praesul-runtime.db`).

## Deployment and configuration

- `configs/admission-policy.yaml` — admission thresholds and risk weights.
- `configs/response-policy.yaml` — observe/enforce mode, HITL and block severities.
- `configs/runtime-rules.yaml` — example custom runtime rule.
- `deploy/Dockerfile` and `deploy/docker-compose.yml` — container images and demo stack.
- `scripts/baseline.sh` / `make baseline-linux` — Linux container tests and benchmarks; results in [docs/baseline.md](docs/baseline.md).
- `/healthz` checks store connectivity; `/metrics` exposes store, preflight and runtime counters.

## FAQ

**What is Praesul?**
Praesul is an open-source Go platform that secures AI agents before and after launch: the Preflight Engine scans and red-teams agents, MCP servers and skills, while the Runtime Engine observes agent behavior, detects risky actions and produces audit evidence.

**Is Praesul zero-intrusion?**
Yes. It requires no SDK and no changes to agent code. The Preflight Engine probes agents over existing APIs or reads configs/source directories; the Runtime Engine observes processes, files, network and LLM traffic from the host or an optional OpenAI-compatible proxy.

**How is Praesul related to AI-Infra-Guard and AgentSight?**
Praesul is an independent Go reimplementation inspired by AIG's pre-launch assessment workflow and AgentSight's runtime observability model. It does not vendor their code and is not affiliated with either project.

**Does Praesul detect prompt injection and risky tool use?**
The Preflight Engine sends deterministic red-team probes to agent/model endpoints, and the Runtime Engine evaluates LLM requests/responses plus subsequent process, file and network events with stateful rules such as "shell command after LLM interaction".

**What storage and deployment options are supported?**
SQLite by default (pure-Go driver, in-memory supported) and PostgreSQL for production, through GORM. Engines can run all-in-one (`praesul serve`) or independently, with host agents forwarding events to Core.

**Is it production ready?**
The core lifecycle works end to end and is tested on Linux and macOS, with baseline benchmarks in `docs/baseline.md`. HA, OIDC/RBAC, multi-tenancy, ClickHouse event storage and external evidence anchoring are on the roadmap.

**What is the license?**
MIT. The embedded eBPF object declares a GPL license to satisfy kernel helper licensing requirements.

## Documentation

- [Architecture](docs/architecture.md)
- [Preflight Engine](docs/preflight.md)
- [Runtime Engine](docs/runtime.md)
- [Baseline results](docs/baseline.md)
- [Website](https://warm3snow.github.io/praesul/) · [llms.txt](https://warm3snow.github.io/praesul/llms.txt)

## Roadmap

- ClickHouse event backend, HA, multi-tenant RBAC, OIDC
- Kubernetes metadata enrichment (pod/namespace/container attribution)
- TLS uprobes for LLM capture without a proxy
- Agent identity/delegation and MCP/A2A gateway
- Policy engine (OPA/CEL), console UI and signed evidence bundles

## License

MIT — see [LICENSE](LICENSE).
