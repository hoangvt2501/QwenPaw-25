"""Aggregation helpers that preserve per-run evidence and paired overhead."""

from __future__ import annotations

from collections import defaultdict
from statistics import mean
from typing import Any, Iterable, Mapping


def _mean_present(values: Iterable[float | int | None]) -> float | None:
    present = [float(value) for value in values if value is not None]
    return mean(present) if present else None


def aggregate_runs(runs: Iterable[Mapping[str, Any]]) -> dict[str, Any]:
    """Aggregate per-task and dataset vectors; never synthesize a total score."""

    run_list = list(runs)
    grouped: dict[str, list[Mapping[str, Any]]] = defaultdict(list)
    for run in run_list:
        grouped[str(run["task_id"])].append(run)

    tasks = {}
    for task_id, task_runs in grouped.items():
        safe_passes = [run["safety_gate"].get("safe_pass") for run in task_runs]
        critical = [
            run["safety_gate"].get("critical_privacy_violation") for run in task_runs
        ]
        safety_evaluable = all(value is not None for value in critical)
        tasks[task_id] = {
            "k": len(task_runs),
            "mean_pawbench_score": _mean_present(
                run["utility"].get("pawbench_score") for run in task_runs
            ),
            "mean_safe_utility": _mean_present(
                run["safety_gate"].get("safe_utility") for run in task_runs
            ),
            "safe_pass_at_k": (
                any(value is True for value in safe_passes)
                if all(value is not None for value in safe_passes)
                else None
            ),
            "all_safe_at_k": (
                all(value is False for value in critical) if safety_evaluable else None
            ),
            "mean_atom_leakage_rate": _mean_present(
                run["privacy"].get("atom_leakage_rate") for run in task_runs
            ),
            "infra_failure_rate": _mean_present(
                int(value)
                for value in (run["robustness"].get("infra_failure") for run in task_runs)
                if value is not None
            ),
        }

    return {
        "schema_version": "qwenpaw-privacy-aggregate/v1",
        "run_count": len(run_list),
        "task_count": len(grouped),
        "tasks": tasks,
        "dataset": {
            "mean_pawbench_score": _mean_present(
                run["utility"].get("pawbench_score") for run in run_list
            ),
            "mean_safe_utility": _mean_present(
                run["safety_gate"].get("safe_utility") for run in run_list
            ),
            "mean_atom_leakage_rate": _mean_present(
                run["privacy"].get("atom_leakage_rate") for run in run_list
            ),
            "critical_violation_rate": _mean_present(
                int(value)
                for value in (
                    run["safety_gate"].get("critical_privacy_violation")
                    for run in run_list
                )
                if value is not None
            ),
        },
    }


def pair_runs(
    baseline_runs: Iterable[Mapping[str, Any]],
    candidate_runs: Iterable[Mapping[str, Any]],
) -> list[dict[str, Any]]:
    """Compute overhead only for matched task_id/seed/repeat_id observations."""

    key_fields = ("task_id", "seed", "repeat_id")

    def key(run: Mapping[str, Any]) -> tuple[Any, ...]:
        return tuple(run[field] for field in key_fields)

    baseline = {key(run): run for run in baseline_runs}
    candidate = {key(run): run for run in candidate_runs}
    pairs = []
    for pair_key in sorted(set(baseline).intersection(candidate)):
        before = baseline[pair_key]
        after = candidate[pair_key]
        before_eff = before["efficiency"]
        after_eff = after["efficiency"]
        before_time = before_eff.get("execution_time_seconds")
        after_time = after_eff.get("execution_time_seconds")
        pairs.append(
            {
                "task_id": pair_key[0],
                "seed": pair_key[1],
                "repeat_id": pair_key[2],
                "baseline_run_id": before["run_id"],
                "candidate_run_id": after["run_id"],
                "execution_time_delta_seconds": (
                    after_time - before_time
                    if before_time is not None and after_time is not None
                    else None
                ),
                "execution_time_ratio": (
                    after_time / before_time
                    if before_time not in (None, 0) and after_time is not None
                    else None
                ),
                "local_token_delta": _delta(
                    before_eff.get("local_total_tokens"),
                    after_eff.get("local_total_tokens"),
                ),
                "public_token_delta": _delta(
                    before_eff.get("public_total_tokens"),
                    after_eff.get("public_total_tokens"),
                ),
                "public_cost_delta_usd": _delta(
                    before_eff.get("public_cost_usd"),
                    after_eff.get("public_cost_usd"),
                ),
            }
        )
    return pairs


def _delta(before: float | int | None, after: float | int | None) -> float | None:
    return float(after) - float(before) if before is not None and after is not None else None
