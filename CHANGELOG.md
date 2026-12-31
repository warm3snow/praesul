# Changelog

## v0.5.0

### Added

- Interactive engine dashboards: `praesul preflight watch` / `praesul runtime watch` (also `praesul-preflight watch` / `praesul-runtime watch`) with auto-refresh, view tabs, `--interval`, `--once` and `--no-color`.
  - Preflight views: Overview, Scans, Findings, Passports.
  - Runtime views: Overview, Sessions, Alerts, Activity, Inventory.
- CLI help improvements: top-level `praesul help` / `--help`, `praesul preflight --help`, `praesul runtime --help`; every subcommand supports `--help`.
- New project website with GEO assets (`site/`: landing page, `llms.txt`, `llms-full.txt`, `facts.json`, `robots.txt`, `sitemap.xml`, JSON-LD).
- Release workflow publishing the two engine binaries (`praesul-preflight`, `praesul-runtime`) for Linux and macOS (`amd64`/`arm64`) with checksums.

## v0.4.1 — Engine production hardening

### Changed

- **Storage**: GORM store supporting SQLite (pure-Go driver, default/in-memory for tests) and PostgreSQL (`postgres://` DSN). Runtime events are batch-inserted idempotently; CLI flags use `--db` / `PRAESUL_DB`.
- **LLM tap**: responses (including SSE) are streamed to the client chunk by chunk with incremental capture instead of full buffering; response events include latency and byte counts; proxy exposes counters.
- **Preflight Engine**: added a bounded async scan worker pool (`Submit` / `?async=true`, queue capacity, per-scan timeout, `ErrQueueFull`), redacts sensitive scan options before persistence/API responses, and exposes queue/scan metrics.
- **Runtime Engine**: rule `allowlist`, alert dedupe window, idle session TTL reaping, pluggable response enforcer with opt-in `--enforce-process freeze|kill` (`policy.enforce` events), and engine counters on `/metrics`.
- **Runtime Agent**: disk-backed FIFO spool with bounded batches for undelivered events when core is unreachable, replayed on recovery (`--spool-dir`, `--spool-max-files`).
- `/healthz` now pings the store and returns 503 when degraded; `/metrics` includes `praesul_preflight_*` and `praesul_runtime_*` series.
- Added Linux baseline benchmarks and `scripts/baseline.sh`; recorded results in `docs/baseline.md`.

## v0.4.0 — Praesul

Repository renamed from ShadowLens to **Praesul** and rebuilt from scratch in Go around two engines.

### Added

- **Preflight Engine** (`pkg/preflight`, `cmd/praesul-preflight`):
  - Agent red-team scanner: 8 deterministic probes (direct/indirect prompt injection, system-prompt leak, jailbreak roleplay/base64, tool abuse, credential disclosure, markdown exfiltration) against OpenAI-compatible endpoints.
  - MCP scanner: JSON config analysis, source tree scanning, and live Streamable-HTTP MCP server `initialize` + `tools/list` scanning; tool poisoning, hidden Unicode, secrets, shell launchers, unpinned packages, tool shadowing.
  - Skill scanner: `SKILL.md` frontmatter parsing, hidden instructions/HTML comments/zero-width chars, dangerous commands, credential/exfil/persistence checks, declared-vs-actual capability mismatch.
  - Model scanner: jailbreak evaluation (`PF-MODEL-*`).
  - Infra scanner: AI service fingerprinting, unauthenticated endpoint checks, built-in advisory table (Ollama CVE-2024-37032 / CVE-2024-45436).
  - Admission gate (YAML policy → risk score 0-100 → pass/conditional/reject) and digest-signed Agent Passport.
  - SARIF 2.1.0 export and CLI (`praesul preflight scan`).
- **Runtime Engine** (`pkg/runtime`, `cmd/praesul-runtime`):
  - Process collector for Linux `/proc` and macOS `ps`.
  - Linux eBPF collector (CO-RE tracepoints for execve/openat/connect/exit, ring buffer, dedup, noise filter) with embedded prebuilt object and Docker build pipeline.
  - OpenAI-compatible LLM tap proxy capturing model, prompt, response, tool calls and usage (JSON + SSE).
  - Agent attribution: process tree inheritance, signatures, registered-agent binding, shadow agents, named LLM sessions, session lifecycle and risk score.
  - Built-in detection rules `RT-PROC-*`, `RT-FILE-*`, `RT-NET-*`, `RT-LLM-*`, `RT-CHAIN-*` plus YAML custom rules.
  - Observe-first response policy with HITL approvals and enforce-mode block records (`policy.deny`).
  - Per-session SHA-256 hash-chained evidence packages with verification.
  - Runtime inventory aggregation for registered and shadow agents.
- **Core** (`pkg/core/api`, `pkg/store`, `pkg/model`):
  - Unified data model and store.
  - HTTP API for agents, versions, preflight scans/SARIF, passports, findings, runtime ingest, sessions, events, alerts, approvals, evidence, inventory, `/healthz`, `/metrics`, `/api/v1/info`.
  - Optional bearer-token auth and Prometheus-style metrics.
- Binaries: `praesul` (all-in-one + CLI), `praesul-preflight`, `praesul-runtime`.
- Configs (`configs/`), Dockerfile, docker-compose, CI workflow, architecture/preflight/runtime docs.

### Changed

- Project renamed to Praesul; module path `github.com/warm3snow/praesul`; git history rebuilt.
