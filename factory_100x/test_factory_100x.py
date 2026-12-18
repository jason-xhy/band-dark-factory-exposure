"""Verification tests for Factory v2.1 100x engine integration."""
from __future__ import annotations

import json
import pathlib


def test_factory_100x_results_contract():
    results_path = pathlib.Path(__file__).resolve().parents[1] / "factory_100x" / "results.json"
    data = json.loads(results_path.read_text(encoding="utf-8"))
    assert len(data["unbounded_metrics"]) == 4
    for name, metric in data["unbounded_metrics"].items():
        assert float(metric["ratio"]) >= 100.0, f"{name} ratio {metric['ratio']} < 100x"
    gov = data.get("governance") or data.get("governance_summary") or {}
    assert gov.get("frozen_core_passed") is True
    assert gov.get("finish_gate_passed") is True
    assert gov.get("steady_state_passed") is True
    assert gov.get("ipr_succeeded") is True
    assert int(gov.get("total_assertions", 0)) >= 100
