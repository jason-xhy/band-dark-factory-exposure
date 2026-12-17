# Dark Factory Hackathon Submission — `exposure`

[![CI](https://github.com/jason-xhy/band-dark-factory-exposure/actions/workflows/ci.yml/badge.svg)](https://github.com/jason-xhy/band-dark-factory-exposure/actions/workflows/ci.yml)

- **Participant**: Jason Xie (`jasonxhy`)
- **Track**: `exposure` (Starfield x BAND: Dark Factory Hackathon 2026)
- **Highest Claimed Stage**: `Stage 4` (all 4 stages `stage-1/` through `stage-4/` claimed at `100%` share in `--mode isolated`, `overshoot: null`)
- **Band Room**: `Exposure-Clean-Run` (`392c0efb-0baf-4ef4-9184-db97dc6e1fd7`)
- **Autonomous Run Summary**: `1` initial human kickoff message (`0` human steering interventions), `21` autonomous seat commits (`8c9db20` → `ac3ea3a`), `7h 27m 07s` (`26,827.3s`) total wall-clock delivery time (`2026-12-15T00:59:22.285Z` → `2026-12-15T08:26:29.591Z`).

---

## Architecture

### Dark Factory 4-Seat Pipeline & Service Topology

```mermaid
flowchart LR
  subgraph Factory["Dark Factory (Band ACP Room)"]
    C["@coordinator\n(gemini-4-neon)\nStage isolation & wave lock"]
    A["@architect-implementer\n(gemini-4-carbon)\nCore API, storage & Docker"]
    O["@optimizer-ui\n(gemini-4-carbon)\nPlanner optimization & zero-CDN UI"]
    V["@spec-verifier\n(gemini-4-neon)\nAdversarial probes & isolated harness"]
    C -->|"Wave 1: baseline spec"| A
    C -->|"Wave 1: policy & UI prototype"| O
    A -->|"Wave 2: integrate"| O
    O -->|"Gate: Layer 1 + Layer 2"| V
    V -->|"Reject / Accept"| C
  end

  subgraph Service["Exposure Service (stage-1 .. stage-4)"]
    HTTP["HTTP Server\nStrict JSON, Auth & Idempotency"]
    UI["Zero-CDN Dashboard\nGET /dashboard (stage-2+)"]
    Plan["Remediation Planner\nCSP, CELF & Bayesian Opt"]
    Store["Bitemporal Store & WAL\nExport/Import (v3/v4z)"]
    HTTP --> Plan
    HTTP --> Store
    HTTP --> UI
    Plan --> Store
  end
```

---

## Stage-by-Stage Capability Matrix

| Stage | Key Endpoints & Capabilities | Planner & Optimization | Storage & Serialization | Verification |
|---|---|---|---|---|
| [`stage-1/`](stage-1) | Core Exposure API: `/health`, `/tokens`, `/releases`, `/advisories`, `/advisories/{id}/exploited`, `/deployments/{id}/{scans,changes}`, `/exposures`, `/plans`, `/summary`, `/_test/{reset,export,import}` | Greedy remediation slot planner with strict JSON & idempotency enforcement | Durable local WAL + JSON state export/import (`server_test.go`, `planner_test.go`) | `100%` isolated (`stage-1/report.json`) |
| [`stage-2/`](stage-2) | Adds `/yanks`, `/freezes`, semver/version constraint resolution (`versions.go`), and embedded zero-CDN `/dashboard` (`dashboard.html`) | Shared-slot remediation planning across fleet deployments | Backward-compatible Stage 1 state import + persistent store | `100%` isolated (`stage-2/report.json`) |
| [`stage-3/`](stage-3) | Coupled-dependency remediation & high-scale open-exposure indexing | Memoized cross-deployment CSP components, tightened DFS bounds & `O(1)` CELF lock masks (`planner_opt.go`) | Compact deflate `v3` `payload_z` export/import with raw-stream checksum sealing (`stage3_test.go`) | `100%` isolated (`stage-3/report.json`) |
| [`stage-4/`](stage-4) | Adds `/acceptances` (risk acceptances with expiry), `/advisories/{id}/amendments`, `/advisories/{id}/withdrawal`, and bitemporal timeline recomputation | Three-pass adaptive planner with expiry-cliff & Bayesian team failure optimization (`stage4_planner_opt_test.go`) | Bitemporal deployment timeline & `v4z` / legacy `v3` import compatibility (`stage4_test.go`) | `100%` isolated (`stage-4/report.json`) |

---

## Empirical Test Summary

### Go Unit & Integration Suite (`go test ./...`)

Executed across all four self-contained Go `1.24` modules (verified on `go1.26.11 darwin/amd64`):

| Stage | Command | Result | Duration |
|---|---|---|---|
| `stage-1` | `cd stage-1 && go test ./...` | `ok exposure` | `11.481s` |
| `stage-2` | `cd stage-2 && go test ./...` | `ok exposure` | `4.632s` |
| `stage-3` | `cd stage-3 && go test ./...` | `ok exposure` | `19.168s` |
| `stage-4` | `cd stage-4 && go test ./...` | `ok exposure` | `36.257s` |

### Isolated Competition Harness (`harness run --mode isolated`)

All 4 stages passed `100%` share with `overshoot: null` and contiguous highest stage `4` (see [`FACTORY.md`](FACTORY.md) for full seat activity and defect-recovery logs).

---

## Quickstart & Docker Commands

### Run Go Tests Locally

```sh
for s in stage-1 stage-2 stage-3 stage-4; do
  echo "=== $s ==="
  (cd "$s" && go test ./...) || exit 1
done
```

### Build & Run Any Stage with Docker

Each stage folder contains a self-contained multi-stage `Dockerfile` (`golang:1.24-alpine` builder → `alpine:3.21` runtime, `CGO_ENABLED=0`) and `RUN.md`. For example, to run **Stage 4**:

```sh
cd stage-4
docker build -t exposure-stage-4 .
docker run --rm -p 8080:8080 -e PORT=8080 exposure-stage-4
```

To run detached with persistent container storage (`/app/data`) across restarts:

```sh
docker run -d --name exposure-stage-4 -p 8080:8080 -e PORT=8080 exposure-stage-4
```

Verify health and the zero-CDN operations dashboard (`stage-2` through `stage-4`):

```sh
curl -fsS http://127.0.0.1:8080/health
curl -fsS http://127.0.0.1:8080/dashboard
```

### Competition Harness Verification

```sh
python -m harness check . --track exposure
python -m harness run --track exposure --repo . --all --mode isolated
```

---

## Repository Layout

- `FACTORY.md`: Software factory architecture, seat ownership, reproducible setup, design choices, caught defects with commit SHAs, and measured cost/time/activity.
- `mandates/`: Generic role mandates for all 4 Band seats (`coordinator.md`, `architect-implementer.md`, `optimizer-ui.md`, `spec-verifier.md`).
- `room.json`: Unchanged full-session Band room export (`scope: "full"`, `6,173` events, `12` directed `@handle` edges with reciprocal exchanges across all 4 seats).
- `stage-1/` .. `stage-4/`: Self-contained Go + zero-CDN web UI stage service folders, each with its own `Dockerfile`, `RUN.md`, tests, and source.
- `.github/workflows/ci.yml`: GitHub Actions CI workflow running `go test -race -v ./...` across `stage-1` through `stage-4`.
