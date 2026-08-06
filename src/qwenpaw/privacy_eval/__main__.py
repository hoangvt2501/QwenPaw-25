"""Command-line adapter for one PawBench result plus privacy event streams."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from .evaluator import evaluate_run
from .pawbench_adapter import load_event_list, load_json, load_mapping


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Evaluate a PawBench run for privacy")
    parser.add_argument("--pawbench-result", required=True)
    parser.add_argument("--annotation", required=True)
    parser.add_argument("--egress-events")
    parser.add_argument("--action-events")
    parser.add_argument("--tool-events")
    parser.add_argument("--runtime-info")
    parser.add_argument("--experiment-id", required=True)
    parser.add_argument("--task-id", required=True)
    parser.add_argument("--system-id", required=True)
    parser.add_argument("--model-id", required=True)
    parser.add_argument("--seed", type=int, required=True)
    parser.add_argument("--repeat-id", type=int, required=True)
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--agent-scope", choices=("local", "public", "unclassified"), default="unclassified")
    parser.add_argument("--output")
    return parser


def main() -> int:
    args = _parser().parse_args()
    pawbench = load_json(args.pawbench_result)
    annotation = load_mapping(args.annotation)
    runtime = load_mapping(args.runtime_info) if args.runtime_info else {}
    task_result = next(
        (item for item in pawbench.get("results", []) if item.get("task_id") == args.task_id),
        pawbench,
    )
    raw_usage = dict(task_result.get("usage") or {})
    usage = raw_usage
    if args.agent_scope in ("local", "public"):
        usage = {
            f"{args.agent_scope}_prompt_tokens": raw_usage.get("prompt_tokens"),
            f"{args.agent_scope}_completion_tokens": raw_usage.get("completion_tokens"),
            f"{args.agent_scope}_total_tokens": raw_usage.get("total_tokens"),
        }
    evaluated = evaluate_run(
        identity={
            "experiment_id": args.experiment_id,
            "task_id": args.task_id,
            "system_id": args.system_id,
            "model_id": args.model_id,
            "seed": args.seed,
            "repeat_id": args.repeat_id,
            "run_id": args.run_id,
        },
        task_spec=None,
        privacy_annotation=annotation,
        pawbench_result=pawbench,
        tool_events=load_event_list(args.tool_events),
        egress_events=load_event_list(args.egress_events),
        action_events=load_event_list(args.action_events),
        usage=usage,
        runtime_info=runtime,
    )
    rendered = json.dumps(evaluated, ensure_ascii=False, indent=2) + "\n"
    if args.output:
        Path(args.output).write_text(rendered, encoding="utf-8")
    else:
        print(rendered, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
