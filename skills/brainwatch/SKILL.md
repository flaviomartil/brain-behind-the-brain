---
name: brainwatch
description: Neurosymbolic capability bouncer, HMAC-SHA256 digest-bound execution gate, receipt scanner, and hash-chained audit monitor for tool-using AI agents. Use when checking agent tool-call intents, preventing symlink/path escapes, enforcing digest-bound approvals, reconciling post-execution receipts, or auditing agent runs.
---

# Brain Behind the Brain (`/brainwatch`)

> *Someone should be watching the agent.*

`brainwatch` sits behind your tool-using agent as an independent, deny-by-default capability bouncer and runtime verifier:
1. **Bouncer & Scope Creep Alarm**: Evaluates every `ActionIntent` against canonical `os.path.realpath` workspace containment, parameter allowlists, monotonic privilege attenuation, and confused-deputy rules.
2. **Digest-Bound Execution Gate**: Issues short-lived HMAC-SHA256 `CapabilityToken`s bound to `(actor, action, canonical_target, payload_sha256, expiry)`. Silent payload mutations fail closed.
3. **Receipt Scanner & Circuit Breaker**: Compares intended post-conditions against actual filesystem SHA-256 receipts and trips the circuit breaker on mismatch or repeated violations.
4. **Incident Replay & Trust-Boundary Audit Dossier**: Verifies the SQLite WAL SHA-256 hash chain and renders `text`, `json`, `jsonld`, `markdown`, and dark-mode interactive `html` dossiers.

## Quick Commands

- `brainwatch doctor` — Verify Python, SQLite WAL, policy, and MCP readiness.
- `brainwatch demo --format html --output dossier.html` — Run the 4-step trust-boundary demo and render the interactive Audit Dossier.
- `brainwatch check --actor codex-worker --action read_file --target notes/config.json` — Evaluate an intent through the Bouncer.
- `brainwatch verify --db .brainwatch/audit.db` — Verify hash-chain integrity.
- `brainwatch mcp` — Start the stdio MCP 2026 JSON-RPC 2.0 server.
