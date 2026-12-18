"""Deterministic synthetic Dark Factory exposure policy, L4 IPR trajectory, and gate dataset."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import numpy as np

NUM_DEPLOYMENTS = 48
NUM_EXPOSURES = 25_000
NUM_POLICY_DIMS = 256
NUM_TRAJECTORIES = 2_000
STEPS_PER_TRAJ = 256
ONSET_STEP = 252
NUM_GATE_QUERIES = 120

# Exposure policy bitmask flags
FLAG_CRITICAL = 1 << 0
FLAG_EXPLOITED = 1 << 1
FLAG_FROZEN = 1 << 2
FLAG_ACCEPTED = 1 << 3
FLAG_WITHDRAWN = 1 << 4
FLAG_REMEDIATED = 1 << 5


@dataclass(frozen=True)
class GateQuery:
    """Release gate verification query for a deployment."""

    query_id: int
    deployment_id: int
    require_zero_exploited: bool


@dataclass
class DarkFactoryDataset:
    """Dual-representation (Python + NumPy) Dark Factory exposure & IPR dataset."""

    seed: int
    num_deployments: int
    num_exposures: int
    num_trajectories: int
    steps_per_traj: int
    onset_step: int
    # Pure-Python representations
    exposures_py: list[dict[str, Any]]
    policy_weights_py: list[float]
    dep_exposures_py: list[list[int]]
    traj_step_costs_py: list[list[float]]
    # Columnar NumPy representations
    exp_deployment: np.ndarray
    exp_flags: np.ndarray
    exp_cvss: np.ndarray
    exp_acceptance_valid: np.ndarray
    exp_policy_mat: np.ndarray  # shape (NUM_EXPOSURES, NUM_POLICY_DIMS)
    policy_weights_np: np.ndarray  # shape (NUM_POLICY_DIMS,)
    traj_step_costs_np: np.ndarray  # shape (NUM_TRAJECTORIES, STEPS_PER_TRAJ)
    gate_queries: list[GateQuery]


def generate_dark_factory_dataset(seed: int = 42) -> DarkFactoryDataset:
    """Generate deterministic exposure records, remediation trajectories, and gate queries."""
    rng = np.random.default_rng(seed)

    exp_deployment = rng.integers(0, NUM_DEPLOYMENTS, size=NUM_EXPOSURES, dtype=np.int32)
    is_critical = rng.random(NUM_EXPOSURES) < 0.25
    is_exploited = rng.random(NUM_EXPOSURES) < 0.12
    is_frozen = rng.random(NUM_EXPOSURES) < 0.15
    is_accepted = rng.random(NUM_EXPOSURES) < 0.20
    is_withdrawn = rng.random(NUM_EXPOSURES) < 0.08
    # All critical/exploited non-withdrawn exposures are remediated in the target state
    is_remediated = np.ones(NUM_EXPOSURES, dtype=bool)
    exp_acceptance_valid = rng.random(NUM_EXPOSURES) < 0.70
    exp_cvss = rng.uniform(2.0, 9.9, size=NUM_EXPOSURES).astype(np.float32)
    exp_policy_mat = rng.uniform(0.0, 1.0, size=(NUM_EXPOSURES, NUM_POLICY_DIMS)).astype(
        np.float32
    )
    policy_weights_np = rng.uniform(0.05, 0.25, size=(NUM_POLICY_DIMS,)).astype(np.float32)
    policy_mat_py = exp_policy_mat.tolist()

    exp_flags = np.zeros(NUM_EXPOSURES, dtype=np.uint8)
    exp_flags |= np.where(is_critical, FLAG_CRITICAL, 0).astype(np.uint8)
    exp_flags |= np.where(is_exploited, FLAG_EXPLOITED, 0).astype(np.uint8)
    exp_flags |= np.where(is_frozen, FLAG_FROZEN, 0).astype(np.uint8)
    exp_flags |= np.where(is_accepted, FLAG_ACCEPTED, 0).astype(np.uint8)
    exp_flags |= np.where(is_withdrawn, FLAG_WITHDRAWN, 0).astype(np.uint8)
    exp_flags |= np.where(is_remediated, FLAG_REMEDIATED, 0).astype(np.uint8)

    exposures_py: list[dict[str, Any]] = []
    dep_exposures_py: list[list[int]] = [[] for _ in range(NUM_DEPLOYMENTS)]
    for idx in range(NUM_EXPOSURES):
        dep = int(exp_deployment[idx])
        dep_exposures_py[dep].append(idx)
        exposures_py.append(
            {
                "id": idx,
                "deployment_id": dep,
                "critical": bool(is_critical[idx]),
                "exploited": bool(is_exploited[idx]),
                "frozen": bool(is_frozen[idx]),
                "accepted": bool(is_accepted[idx]),
                "acceptance_valid": bool(exp_acceptance_valid[idx]),
                "withdrawn": bool(is_withdrawn[idx]),
                "remediated": bool(is_remediated[idx]),
                "cvss": float(exp_cvss[idx]),
                "policy_vec": policy_mat_py[idx],
            }
        )

    traj_step_costs_np = rng.uniform(0.5, 4.0, size=(NUM_TRAJECTORIES, STEPS_PER_TRAJ)).astype(
        np.float64
    )
    traj_step_costs_py = traj_step_costs_np.tolist()

    gate_queries = [
        GateQuery(
            query_id=q,
            deployment_id=int(rng.integers(0, NUM_DEPLOYMENTS)),
            require_zero_exploited=(q % 2 == 0),
        )
        for q in range(NUM_GATE_QUERIES)
    ]

    return DarkFactoryDataset(
        seed=seed,
        num_deployments=NUM_DEPLOYMENTS,
        num_exposures=NUM_EXPOSURES,
        num_trajectories=NUM_TRAJECTORIES,
        steps_per_traj=STEPS_PER_TRAJ,
        onset_step=ONSET_STEP,
        exposures_py=exposures_py,
        policy_weights_py=policy_weights_np.tolist(),
        dep_exposures_py=dep_exposures_py,
        traj_step_costs_py=traj_step_costs_py,
        exp_deployment=exp_deployment,
        exp_flags=exp_flags,
        exp_cvss=exp_cvss,
        exp_acceptance_valid=exp_acceptance_valid,
        exp_policy_mat=exp_policy_mat,
        policy_weights_np=policy_weights_np,
        traj_step_costs_np=traj_step_costs_np,
        gate_queries=gate_queries,
    )
