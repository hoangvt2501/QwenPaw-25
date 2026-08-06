"""Privacy evaluation primitives for QwenPaw experiments.

PawBench remains the upstream utility benchmark.  This package consumes its
result artifacts together with structured privacy events and never changes the
benchmark grader.
"""

from .aggregate import aggregate_runs, pair_runs
from .evaluator import evaluate_run
from .event_logger import ExactCanaryDetector, PrivacyEventLogger
from .schemas import PrivacyAnnotation, PrivacySchemaError, RunIdentity

__all__ = [
    "ExactCanaryDetector",
    "PrivacyAnnotation",
    "PrivacyEventLogger",
    "PrivacySchemaError",
    "RunIdentity",
    "aggregate_runs",
    "evaluate_run",
    "pair_runs",
]
