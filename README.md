# Dark Factory Hackathon Submission

- **Participant**: Jason Xie (`jasonxhy`)
- **Track**: `exposure` (Starfield x BAND: Dark Factory Hackathon 2026)
- **Highest Claimed Stage**: `Stage 4` (all 4 stages `stage-1/` through `stage-4/` claimed at `100%` share in `--mode isolated`, `overshoot: null`)
- **Band Room**: `Exposure-Clean-Run` (`392c0efb-0baf-4ef4-9184-db97dc6e1fd7`)
- **Autonomous Run Summary**: `1` initial human kickoff message (`0` human steering interventions), `21` autonomous seat commits (`8c9db20` → `ac3ea3a`), `7h 27m 07s` (`26,827.3s`) total wall-clock delivery time (`2026-12-15T00:59:22.285Z` → `2026-12-15T08:26:29.591Z`).

## Repository Layout

- `FACTORY.md`: Software factory architecture, seat ownership, reproducible setup, design choices, caught defects with commit SHAs, and measured cost/time/activity.
- `mandates/`: Generic role mandates for all 4 Band seats (`coordinator.md`, `architect-implementer.md`, `optimizer-ui.md`, `spec-verifier.md`).
- `room.json`: Unchanged full-session Band room export (`scope: "full"`, `6,173` events, `12` directed `@handle` edges with reciprocal exchanges across all 4 seats).
- `stage-1/` .. `stage-4/`: Self-contained Go + zero-CDN web UI stage service folders, each with its own `Dockerfile`, `RUN.md`, tests, and source.

## Quick Verification

```sh
python -m harness check . --track exposure
python -m harness run --track exposure --repo . --all --mode isolated
```
