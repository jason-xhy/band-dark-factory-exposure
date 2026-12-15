# Dark Factory Architecture (`FACTORY.md`)

## 1. Factory Seats, Ownership & Reproducible Setup

### Seat Roster & Mandates

| Seat | Handle | Harness & Model | Responsibility | Mandate |
|---|---|---|---|---|
| **Coordinator** | `@coordinator` | Antigravity (`gemini-4-neon`) | Stage isolation, verbatim spec handoffs, parallel task orchestration, final reporting | [`mandates/coordinator.md`](mandates/coordinator.md) |
| **Architect Implementer** | `@architect-implementer` | Antigravity (`gemini-4-carbon`) | Containerization (`Dockerfile`, `RUN.md`), data model, concurrency/restart durability, baseline spec implementation | [`mandates/architect-implementer.md`](mandates/architect-implementer.md) |
| **Optimizer UI** | `@optimizer-ui` | Antigravity (`gemini-4-carbon`) | Decision-policy benchmarking/optimization against allowed stage simulators & self-contained zero-CDN web UI | [`mandates/optimizer-ui.md`](mandates/optimizer-ui.md) |
| **Spec Verifier** | `@spec-verifier` | Antigravity (`gemini-4-neon`) | Two-layer gate: black-box unshipped-spec adversarial probing + serial `harness run --mode isolated` verification | [`mandates/spec-verifier.md`](mandates/spec-verifier.md) |

### Standing Up This Factory on Another Machine

1. Install Band (`v0.6.3+`) and Antigravity CLI (`agy` `v1.5.30+`), and initialize an empty submission repository with `mandates/*.md`, `README.md`, and `FACTORY.md`.
2. Create 4 isolated per-seat working directories (e.g. `seats/<role>/`), copying only that role's generic `mandates/<role>.md` into `seats/<role>/GEMINI.md`.
3. Launch each seat with `agy acp --include-default-customizations=false` via Band ACP transport (`This Device`) so seats inherit zero host-global customizations or track hints.
4. Add all 4 seats to one fresh Band room, verify all 4 peers report `Connected running=true`, and post a single kickoff prompt to `@coordinator` naming the absolute submission repo path and track.

## 2. Design Choices, Wave Protocol & Lessons from Toy Rehearsal

1. **Four-seat separation over three**: Splitting optimization & UI (`@optimizer-ui`) from core backend architecture (`@architect-implementer`) prevents one seat from carrying >90% of commits (`13` commits by `@architect-implementer`, `8` commits by `@optimizer-ui`, `0` commits by independent `@spec-verifier`), improves decision-policy quality & UI polish, and keeps each commit scoped.
2. **Wave 1 / Wave 2 parallel execution**: While `@architect-implementer` builds the baseline `stage-N/` container and storage engine, `@optimizer-ui` prototypes and benchmarks the decision policy and zero-CDN UI in `/tmp/`, and `@spec-verifier` builds an independent external black-box probe + reference oracle in `/tmp/`. Once baseline lands, `@optimizer-ui` integrates in Wave 2 before `@spec-verifier` runs the exclusive verification gate.
3. **Exclusive single-slot Docker verification lock**: Learned from our `toy` rehearsal that concurrent Docker builds from multiple seats contend for CPU/RAM and distort `--cpus=2 --memory=3g` latency checks. `@coordinator` enforces an explicit exclusive Docker slot and cleans up temporary containers before any `ACCEPT` verdict.
4. **Two-layer verification (`@spec-verifier`)**: Because shipped checks sample only a small subset of the graded suite, `@spec-verifier` runs Layer 1 external adversarial black-box probes (max-scale latency, corrupted/trailing-stream state transfers, `SIGKILL` crash/restart, upgrade migration, bitemporal moment oracles) before Layer 2 `harness run --mode isolated`.
5. **Strict stage isolation & zero-CDN self-contained builds**: `@coordinator` freezes `stage-N/` (verified untouched via `git diff`) before revealing `stage-(N+1).md`, ensuring zero forward-looking overshoot and reproducible `--network=none` builds.

## 3. Failure Recovery & Caught Defects

Every defect below was caught independently by `@spec-verifier` inside the Band room, rejected before stage acceptance, fixed by the owning seat, and re-verified under both Layer 1 and Layer 2:

1. **Stage 1 max-scale `GET /_test/export` timeout (`b36e5b1` → fixed in `3331bcd`)**:
   - **Caught**: `@spec-verifier` Layer 1 adversarial audit rejected baseline commit `b36e5b1` because `GET /_test/export` took `1.91s–2.54s` at maximum §2 scale vs. the `1.0s` per-request budget.
   - **Fixed**: `@architect-implementer` eliminated multi-pass AST marshaling and hot-path regexes in `3331bcd` (`<500 ms` at max scale), clearing both gates.
2. **Stage 3 max-scale `ComputePlan` & `export` latency (`b863246` → fixed in `79ac2c6` and `06017cd`)**:
   - **Caught**: `@spec-verifier` rejected `b863246` (and flagged remaining `export` headroom on `79ac2c6`) under max-scale coupled-dependency §2 load (`ComputePlan` `1,501.9 ms`, `GET /_test/export` `972.0 ms`).
   - **Fixed**: `@optimizer-ui` memoized cross-deployment CSP components, tightened DFS bounds, and added `O(1)` CELF lock masks in `79ac2c6` (`22.1x` planner speedup); `@architect-implementer` added zero-reflection compact v3 export and a per-deployment open-exposure index in `06017cd`.
3. **Stage 3 §13 `payload_z` tamper & trailing-stream integrity (`06017cd` → fixed in `7dee2c9`)**:
   - **Caught**: `@spec-verifier` rejected `06017cd` when adversarial non-canonical/trailing-byte deflate payloads were accepted during v3 state import.
   - **Fixed**: `@architect-implementer` sealed the compact v3 `payload_z` checksum over raw deflate bytes and rejected trailing/non-canonical streams in `7dee2c9`, passing both Layer 1 and Layer 2.
4. **Stage 4 late-scan bitemporal timeline recomputation (`878597e` → fixed in `ac3ea3a`)**:
   - **Caught**: `@spec-verifier` static + adversarial bitemporal moment-oracle probes against Wave 1 (`878597e`) caught 4 late-scan timeline edge cases: first-ever late scan (`len(scans) == 0`) with `e.Day < published_day <= highestAcceptedDay`, late scans against later-withdrawn advisories, post-scan narrowing/widening advisory amendments, and late safe scans shortening existing `closedSpans`.
   - **Fixed**: `@architect-implementer` recomputed the bitemporal deployment timeline on any late scan below `highestAcceptedDay` in `ac3ea3a`, passing all Layer 1 probes and Layer 2 isolated checks.

## 4. Measured Cost, Activity & Delivery Time

- **Runtime & Provider**: Antigravity CLI (`agy` `v1.5.30`) via Band ACP transport (`This Device`), running `gemini-4-neon` (`@coordinator`, `@spec-verifier`) and `gemini-4-carbon` (`@architect-implementer`, `@optimizer-ui`), covered by Antigravity / Google AI Ultra subscription quota (`$0` marginal API overage; `harness usage` inspects only `~/.claude*` and `~/.codex*` logs).
- **Total Wall-Clock Delivery Time (from `room.json`)**: **`7h 27m 07s` (`26,827.3s`)** across all 4 stages (`2026-12-15T00:59:22.285Z` first agent event → `2026-12-15T08:26:29.591Z` last agent event), with **`1` initial human kickoff message and `0` human interventions**.
- **Per-Seat Room Activity (`room.json`, `6,173` total events)**:
  - `@coordinator`: `31` chat messages, `187` tool calls, `0` commits
  - `@architect-implementer`: `9` chat messages, `802` tool calls, `13` commits
  - `@optimizer-ui`: `11` chat messages, `783` tool calls, `8` commits
  - `@spec-verifier`: `17` chat messages, `782` tool calls, `0` commits

### Per-Stage Isolated Check Results (`harness run --track exposure --all --mode isolated`)

| Folder | Claimed Stage | Share | Overshoot | Highest Contiguous | Report |
|---|---|---|---|---|---|
| `stage-1/` | `1` (`true`) | `1.0` | `null` | `1` | `stage-1/report.json` |
| `stage-2/` | `2` (`true`) | `1.0` | `null` | `2` | `stage-2/report.json` |
| `stage-3/` | `3` (`true`) | `1.0` | `null` | `3` | `stage-3/report.json` |
| `stage-4/` | `4` (`true`) | `1.0` | `null` | `4` | `stage-4/report.json` |
