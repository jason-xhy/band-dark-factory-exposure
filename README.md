# Dark Factory Hackathon Submission

- **Participant**: Jason Xie (`jasonxhy`)
- **Track**: `exposure` (Starfield x BAND: Dark Factory Hackathon 2026)
- **Highest Claimed Stage**: `<FILL AFTER RUN: e.g. Stage 4>`

## Repository Layout

- `FACTORY.md`: Software factory architecture, seat ownership, runtime & model usage (Antigravity Gemini 4), design choices, measured cost/time, and failure recovery.
- `mandates/`: Generic role mandates for all 4 Band seats (`coordinator.md`, `architect-implementer.md`, `optimizer-ui.md`, `spec-verifier.md`).
- `room.json`: Unchanged full-session Band room export showing autonomous multi-seat collaboration and handoffs.
- `stage-1/` .. `stage-4/`: Self-contained stage service folders, each with its own `Dockerfile`, `RUN.md`, and source.

## Quick Verification

```sh
python -m harness check . --track exposure
python -m harness run --track exposure --repo . --all --mode isolated
```
