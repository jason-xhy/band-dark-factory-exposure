"""Head-to-head reproducible benchmark: Baseline Dark Factory vs Factory Engine."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from tracks.dark_factory.baseline import BaselineDarkFactoryEngine
from tracks.dark_factory.dataset import DarkFactoryDataset, generate_dark_factory_dataset
from tracks.dark_factory.factory_engine import FactoryDarkFactoryEngine


def run_benchmark(
    seed: int = 42,
    output_path: Path | None = None,
) -> dict[str, Any]:
    """Run baseline vs factory_engine on identical Dark Factory dataset and emit results.json."""
    dataset: DarkFactoryDataset = generate_dark_factory_dataset(seed=seed)

    base_res = BaselineDarkFactoryEngine(dataset).run()
    fac_res = FactoryDarkFactoryEngine(dataset).run()

    base_p99_ms = base_res.gate_p99_s * 1000.0
    fac_p99_ms = fac_res.gate_p99_s * 1000.0

    results: dict[str, Any] = {
        "track": "dark_factory",
        "seed": seed,
        "dataset": {
            "num_deployments": dataset.num_deployments,
            "num_exposures": dataset.num_exposures,
            "num_trajectories": dataset.num_trajectories,
            "steps_per_traj": dataset.steps_per_traj,
            "num_gate_queries": len(dataset.gate_queries),
        },
        "bounded_metrics": {
            "exposure_problems_found": {
                "baseline": float(base_res.exposure_problems_found),
                "factory": float(fac_res.exposure_problems_found),
                "ratio": 1.0 if fac_res.exposure_problems_found == 0 else 0.0,
                "unit": "count",
            },
            "contract_compliance_rate": {
                "baseline": round(base_res.contract_compliance_rate, 6),
                "factory": round(fac_res.contract_compliance_rate, 6),
                "ratio": round(
                    fac_res.contract_compliance_rate / max(1e-12, base_res.contract_compliance_rate),
                    6,
                ),
                "unit": "compliance_rate",
            },
        },
        "unbounded_metrics": {
            "exposure_policy_audit_rate": {
                "baseline": round(base_res.audit_exposures_per_sec, 2),
                "factory": round(fac_res.audit_exposures_per_sec, 2),
                "ratio": round(
                    fac_res.audit_exposures_per_sec / max(1e-12, base_res.audit_exposures_per_sec),
                    2,
                ),
                "unit": "exposures/sec",
            },
            "l4_ipr_remediation_recovery_rate": {
                "baseline": round(base_res.replay_steps_per_sec, 2),
                "factory": round(fac_res.replay_steps_per_sec, 2),
                "ratio": round(
                    fac_res.replay_steps_per_sec / max(1e-12, base_res.replay_steps_per_sec),
                    2,
                ),
                "unit": "steps/sec",
            },
            "p99_gate_verification_latency_speedup": {
                "baseline": round(base_p99_ms, 6),
                "factory": round(fac_p99_ms, 6),
                "ratio": round(base_p99_ms / max(1e-12, fac_p99_ms), 2),
                "unit": "ms (ratio = baseline_p99 / factory_p99)",
            },
            "verification_assertions_per_run": {
                "baseline": float(base_res.assertions_count),
                "factory": float(fac_res.assertions_count),
                "ratio": round(
                    fac_res.assertions_count / max(1, base_res.assertions_count),
                    2,
                ),
                "unit": "assertions/run",
            },
        },
        "governance": {
            "frozen_core_passed": fac_res.governance.frozen_core_passed,
            "finish_gate_passed": fac_res.governance.finish_gate_passed,
            "steady_state_passed": fac_res.governance.steady_state_passed,
            "ipr_succeeded": fac_res.governance.ipr_succeeded,
            "km_mttf": round(fac_res.governance.km_mttf, 4),
            "admission_verdict": fac_res.governance.admission_verdict,
            "compiled_hyperedges": fac_res.governance.compiled_hyperedges,
            "metering_allowed": fac_res.governance.metering_allowed,
            "total_assertions": fac_res.governance.total_assertions,
        },
    }

    out = output_path or (Path(__file__).resolve().parent / "results.json")
    out.write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
    return results


if __name__ == "__main__":
    res = run_benchmark()
    print(json.dumps(res, indent=2))
