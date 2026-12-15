# Dark Factory Architecture (`FACTORY.md`)

## 1. Factory Seats & Ownership

| Seat | Handle | Harness & Model | Responsibility |
|---|---|---|---|
| **Coordinator** | `@coordinator` | Antigravity (`gemini-4-neon`) | Stage isolation, verbatim spec handoffs, parallel task orchestration, final reporting |
| **Architect Implementer** | `@architect-implementer` | Antigravity (`gemini-4-carbon`) | Containerization (`Dockerfile`, `RUN.md`), data model, concurrency/restart durability, baseline spec implementation |
| **Optimizer UI** | `@optimizer-ui` | Antigravity (`gemini-4-carbon`) | Decision-policy benchmarking/optimization against allowed stage simulators & self-contained zero-CDN web UI |
| **Spec Verifier** | `@spec-verifier` | Antigravity (`gemini-4-neon`) | Two-layer gate: black-box unshipped-spec adversarial probing + serial `harness run --mode isolated` verification |

## 2. Design Choices & Why

1. **Four-seat separation over three**: Splitting optimization & UI (`@optimizer-ui`) from core backend architecture (`@architect-implementer`) prevents one seat from carrying >90% of commits, improves Exposure score & App UI polish, and keeps each commit scoped.
2. **Two-layer verification (`@spec-verifier`)**: Because shipped tests sample only 3–9% of the graded suite, `@spec-verifier` probes unshipped spec clauses externally before running the official isolated harness.
3. **Strict stage isolation**: `@coordinator` freezes `stage-N/` before opening `stage-(N+1).md`, ensuring zero forward-looking leakage and clean `stage-N` non-overshoot.
4. **Isolated ACP seat workspaces (`--include-default-customizations=false`)**: Each seat runs in its own isolated directory containing only its role `GEMINI.md` mandate, preventing any global user customization leakage.
5. **Self-contained isolated-network builds**: All runtime assets and UI bundles are baked into each stage's Docker image so `--mode isolated` (no outbound network, 2 vCPU, 3 GiB RAM) matches host behavior 100%.

## 3. Failure Recovery & Caught Defects

`<FILL AFTER RUN: Document 1-2 real defects caught by @spec-verifier and fixed through the room, referencing commit SHAs>`

## 4. Measured Cost, Runtime & Delivery Time

- **Runtime & Provider**: Antigravity CLI (`agy acp` v1.5.30) via Band ACP transport (`This Device`), running `gemini-4-neon-high` and `gemini-4-carbon-high` (per `docs/participant-guide.md`, `harness usage` collects only Claude/Codex logs, so Antigravity usage/quota and delivery timing are documented here and in `room.json`).
- **Total Wall-Clock Delivery Time**: `<FILL FROM room.json>`
- **Quota / Spend Summary**: `<FILL AFTER RUN FROM agy usage>`
- **Per-Stage Isolated Check Results**: `<FILL FROM harness run --all --mode isolated>`
