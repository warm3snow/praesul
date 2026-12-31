# Changelog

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
  - Unified data model and file-backed/memory store.
  - HTTP API for agents, versions, preflight scans/SARIF, passports, findings, runtime ingest, sessions, events, alerts, approvals, evidence, inventory, `/healthz`, `/metrics`, `/api/v1/info`.
  - Optional bearer-token auth and Prometheus-style metrics.
- Binaries: `praesul` (all-in-one + CLI), `praesul-preflight`, `praesul-runtime`.
- Configs (`configs/`), Dockerfile, docker-compose, CI workflow, architecture/preflight/runtime docs.

### Changed

- Project renamed to Praesul; module path `github.com/warm3snow/praesul`; git history rebuilt.
- Product focus narrowed to the two engines and their shared control plane; previous console/site/eBPF-only agent code removed.

### Notes

- The file store and LLM tap buffering are MVP trade-offs; see `docs/architecture.md` for limits and roadmap.
