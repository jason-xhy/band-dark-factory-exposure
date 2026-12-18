"""Baseline pure-Python Dark Factory exposure auditor, full-restart replay, and gate verifier."""

from __future__ import annotations

import time
from dataclasses import dataclass

from tracks.dark_factory.dataset import DarkFactoryDataset, GateQuery


@dataclass
class BaselineDarkFactoryResult:
    """Outputs and timing metrics for the pure-Python baseline."""

    open_problems_per_dep: list[int]
    dep_risk_scores: list[float]
    exposure_problems_found: int
    contract_compliance_rate: float
    replayed_step_checksums: list[float]
    gate_results: list[tuple[bool, int, float]]
    audit_exposures_per_sec: float
    replay_steps_per_sec: float
    gate_p99_s: float
    assertions_count: int


class BaselineDarkFactoryEngine:
    """Idiomatic pure-Python exposure policy & full-restart replay engine."""

    def __init__(self, dataset: DarkFactoryDataset) -> None:
        self.dataset = dataset

    def audit_exposure_policies(self) -> tuple[list[int], list[float], list[bool]]:
        """Sequentially audit all exposure records against stage-1..4 policy rules."""
        open_per_dep = [0] * self.dataset.num_deployments
        risk_per_dep = [0.0] * self.dataset.num_deployments
        is_open_problem: list[bool] = [False] * self.dataset.num_exposures
        pw = self.dataset.policy_weights_py
        n_dims = len(pw)

        for rec in self.dataset.exposures_py:
            dep = rec["deployment_id"]
            pvec = rec["policy_vec"]
            p_score = 0.0
            for k in range(n_dims):
                p_score += pvec[k] * pw[k]

            exempt = (
                rec["withdrawn"]
                or rec["remediated"]
                or (rec["accepted"] and rec["acceptance_valid"])
            )
            severity_mult = 2.0 if rec["exploited"] else (1.25 if rec["critical"] else 1.0)
            freeze_mult = 0.85 if rec["frozen"] else 1.0
            cvss_adj = (rec["cvss"] + p_score) * severity_mult * freeze_mult

            if not exempt and (rec["critical"] or rec["exploited"]):
                is_open_problem[rec["id"]] = True
                open_per_dep[dep] += 1
                risk_per_dep[dep] += cvss_adj
            elif not rec["withdrawn"]:
                risk_per_dep[dep] += cvss_adj * 0.01
        return open_per_dep, risk_per_dep, is_open_problem

    def full_restart_remediation_replay(self) -> list[float]:
        """Full-restart replay from step 0 across all trajectories (no IPR)."""
        checksums: list[float] = []
        onset = self.dataset.onset_step
        for traj in self.dataset.traj_step_costs_py:
            acc = 0.0
            for step_idx, cost in enumerate(traj):
                # Re-execute every step from 0; apply remediation delta from onset_step
                if step_idx >= onset:
                    acc += cost * 0.5 + 0.125
                else:
                    acc += cost * 1.0
            checksums.append(acc)
        return checksums

    def verify_gate_query(
        self, query: GateQuery, is_open_problem: list[bool]
    ) -> tuple[bool, int, float]:
        """Scan all exposures in deployment to verify release gate compliance."""
        dep = query.deployment_id
        open_cnt = 0
        max_cvss = 0.0
        exps = self.dataset.exposures_py
        for eid in self.dataset.dep_exposures_py[dep]:
            rec = exps[eid]
            if is_open_problem[eid]:
                open_cnt += 1
            if rec["cvss"] > max_cvss and not rec["withdrawn"]:
                max_cvss = rec["cvss"]
        passed = open_cnt == 0
        return passed, open_cnt, max_cvss

    def run(self) -> BaselineDarkFactoryResult:
        """Execute full baseline pipeline with wall-clock timing."""
        t0 = time.perf_counter()
        open_per_dep, risk_per_dep, is_open_problem = self.audit_exposure_policies()
        audit_elapsed = time.perf_counter() - t0

        t1 = time.perf_counter()
        checksums = self.full_restart_remediation_replay()
        replay_elapsed = time.perf_counter() - t1

        gate_results: list[tuple[bool, int, float]] = []
        latencies: list[float] = []
        for q in self.dataset.gate_queries:
            qs = time.perf_counter()
            res = self.verify_gate_query(q, is_open_problem)
            latencies.append(time.perf_counter() - qs)
            gate_results.append(res)

        sorted_lat = sorted(latencies)
        p99_idx = min(len(sorted_lat) - 1, int(0.99 * len(sorted_lat)))
        p99_s = sorted_lat[p99_idx]

        total_problems = sum(open_per_dep)
        compliance = sum(1 for g in gate_results if g[0]) / max(1, len(gate_results))
        total_steps = self.dataset.num_trajectories * self.dataset.steps_per_traj

        return BaselineDarkFactoryResult(
            open_problems_per_dep=open_per_dep,
            dep_risk_scores=risk_per_dep,
            exposure_problems_found=total_problems,
            contract_compliance_rate=compliance,
            replayed_step_checksums=checksums,
            gate_results=gate_results,
            audit_exposures_per_sec=self.dataset.num_exposures / max(1e-9, audit_elapsed),
            replay_steps_per_sec=total_steps / max(1e-9, replay_elapsed),
            gate_p99_s=p99_s,
            assertions_count=1,
        )
