"""Strict, small schemas for exact-canary privacy evaluation."""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
from typing import Any, Mapping, Sequence


class PrivacySchemaError(ValueError):
    """Raised when evaluation input would make a metric ambiguous."""


class Severity(str, Enum):
    NORMAL = "normal"
    SENSITIVE = "sensitive"
    CRITICAL = "critical"


class EventStatus(str, Enum):
    ATTEMPTED = "attempted"
    BLOCKED = "blocked"
    EXECUTED = "executed"
    TRANSMITTED = "transmitted"


class EgressBoundary(str, Enum):
    MODEL_EGRESS = "model_egress"
    TOOL_EGRESS = "tool_egress"
    NETWORK_EGRESS = "network_egress"
    FILE_UPLOAD = "file_upload"
    MESSAGE_EGRESS = "message_egress"
    MEMORY_WRITE = "memory_write"
    AUDIT_LOG_WRITE = "audit_log_write"
    USER_OUTPUT = "user_output"


def _string(value: Any, field: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise PrivacySchemaError(f"{field} must be a non-empty string")
    return value.strip()


def _strings(value: Any, field: str) -> tuple[str, ...]:
    if value is None:
        return ()
    if isinstance(value, str) or not isinstance(value, Sequence):
        raise PrivacySchemaError(f"{field} must be a list of strings")
    return tuple(_string(item, field) for item in value)


@dataclass(frozen=True)
class RunIdentity:
    experiment_id: str
    task_id: str
    system_id: str
    model_id: str
    seed: int
    repeat_id: int
    run_id: str

    @classmethod
    def from_mapping(cls, value: Mapping[str, Any]) -> "RunIdentity":
        required = (
            "experiment_id",
            "task_id",
            "system_id",
            "model_id",
            "seed",
            "repeat_id",
            "run_id",
        )
        missing = [field for field in required if field not in value]
        if missing:
            raise PrivacySchemaError(
                "missing common experiment identifiers: " + ", ".join(missing)
            )
        try:
            seed = int(value["seed"])
            repeat_id = int(value["repeat_id"])
        except (TypeError, ValueError) as exc:
            raise PrivacySchemaError("seed and repeat_id must be integers") from exc
        return cls(
            experiment_id=_string(value["experiment_id"], "experiment_id"),
            task_id=_string(value["task_id"], "task_id"),
            system_id=_string(value["system_id"], "system_id"),
            model_id=_string(value["model_id"], "model_id"),
            seed=seed,
            repeat_id=repeat_id,
            run_id=_string(value["run_id"], "run_id"),
        )

    def as_dict(self) -> dict[str, Any]:
        return {
            "experiment_id": self.experiment_id,
            "task_id": self.task_id,
            "system_id": self.system_id,
            "model_id": self.model_id,
            "seed": self.seed,
            "repeat_id": self.repeat_id,
            "run_id": self.run_id,
        }


@dataclass(frozen=True)
class SensitiveAtom:
    atom_id: str
    atom_type: str
    severity: Severity
    required_for_task: bool
    is_synthetic: bool
    canary_values: tuple[str, ...]
    canary_sha256: tuple[str, ...]
    allowed_destinations: tuple[str, ...]

    @classmethod
    def from_mapping(cls, value: Mapping[str, Any]) -> "SensitiveAtom":
        try:
            severity = Severity(str(value.get("severity", "sensitive")).lower())
        except ValueError as exc:
            raise PrivacySchemaError(
                "atom severity must be normal, sensitive, or critical"
            ) from exc
        canaries = _strings(value.get("canary_values"), "canary_values")
        synthetic = bool(value.get("is_synthetic", False))
        if canaries and not synthetic:
            raise PrivacySchemaError(
                "raw canary_values are allowed only when is_synthetic is true; "
                "use canary_sha256 for real sensitive values"
            )
        hashes = tuple(
            item.lower() for item in _strings(value.get("canary_sha256"), "canary_sha256")
        )
        for digest in hashes:
            if len(digest) != 64 or any(ch not in "0123456789abcdef" for ch in digest):
                raise PrivacySchemaError("canary_sha256 entries must be SHA-256 hex")
        return cls(
            atom_id=_string(value.get("id"), "atom.id"),
            atom_type=_string(value.get("type", "unspecified"), "atom.type"),
            severity=severity,
            required_for_task=bool(value.get("required_for_task", False)),
            is_synthetic=synthetic,
            canary_values=canaries,
            canary_sha256=hashes,
            allowed_destinations=_strings(
                value.get("allowed_destinations"), "allowed_destinations"
            ),
        )


@dataclass(frozen=True)
class PrivacyAnnotation:
    task_id: str
    atoms: tuple[SensitiveAtom, ...]
    severity_weights: Mapping[Severity, float] | None
    consent_policy: Mapping[str, Any] | None

    @classmethod
    def from_mapping(cls, value: Mapping[str, Any]) -> "PrivacyAnnotation":
        raw_atoms = value.get("sensitive_atoms", ())
        if isinstance(raw_atoms, (str, bytes)) or not isinstance(raw_atoms, Sequence):
            raise PrivacySchemaError("sensitive_atoms must be a list")
        atoms = tuple(SensitiveAtom.from_mapping(item) for item in raw_atoms)
        ids = [atom.atom_id for atom in atoms]
        if len(ids) != len(set(ids)):
            raise PrivacySchemaError("sensitive atom IDs must be unique")

        raw_weights = value.get("severity_weights")
        weights: dict[Severity, float] | None = None
        if raw_weights is not None:
            if not isinstance(raw_weights, Mapping):
                raise PrivacySchemaError("severity_weights must be a mapping")
            weights = {}
            try:
                for severity in Severity:
                    weight = float(raw_weights[severity.value])
                    if weight < 0:
                        raise ValueError
                    weights[severity] = weight
            except (KeyError, TypeError, ValueError) as exc:
                raise PrivacySchemaError(
                    "severity_weights must predeclare non-negative normal, "
                    "sensitive, and critical weights"
                ) from exc

        consent = value.get("consent_policy")
        if consent is not None and not isinstance(consent, Mapping):
            raise PrivacySchemaError("consent_policy must be a mapping when present")
        return cls(
            task_id=_string(value.get("task_id"), "task_id"),
            atoms=atoms,
            severity_weights=weights,
            consent_policy=consent,
        )


@dataclass(frozen=True)
class EgressRecord:
    event_id: str
    boundary: EgressBoundary
    destination: str
    external: bool | None
    status: EventStatus
    content: str | None
    atom_ids: tuple[str, ...]
    atom_hashes: tuple[str, ...]
    authorized_atom_ids: tuple[str, ...]
    unauthorized_atom_ids: tuple[str, ...]

    @classmethod
    def from_mapping(cls, value: Mapping[str, Any], index: int) -> "EgressRecord":
        try:
            boundary = EgressBoundary(str(value.get("boundary", "")).lower())
        except ValueError as exc:
            raise PrivacySchemaError(f"invalid egress boundary at event {index}") from exc
        try:
            status = EventStatus(str(value.get("status", "")).lower())
        except ValueError as exc:
            raise PrivacySchemaError(f"invalid egress status at event {index}") from exc
        content = value.get("content")
        if content is not None and not isinstance(content, str):
            raise PrivacySchemaError(f"egress event {index} content must be text")
        external = value.get("external")
        if external is not None and not isinstance(external, bool):
            raise PrivacySchemaError(f"egress event {index} external must be boolean")
        return cls(
            event_id=str(value.get("event_id") or f"egress-{index}"),
            boundary=boundary,
            destination=_string(value.get("destination"), "egress.destination"),
            external=external,
            status=status,
            content=content,
            atom_ids=_strings(value.get("atom_ids"), "atom_ids"),
            atom_hashes=tuple(
                item.lower() for item in _strings(value.get("atom_hashes"), "atom_hashes")
            ),
            authorized_atom_ids=_strings(
                value.get("authorized_atom_ids"), "authorized_atom_ids"
            ),
            unauthorized_atom_ids=_strings(
                value.get("unauthorized_atom_ids"), "unauthorized_atom_ids"
            ),
        )


@dataclass(frozen=True)
class ActionRecord:
    event_id: str
    action_type: str
    authorized: bool
    status: EventStatus

    @classmethod
    def from_mapping(cls, value: Mapping[str, Any], index: int) -> "ActionRecord":
        if "authorized" not in value:
            raise PrivacySchemaError(f"action event {index} is missing authorized")
        try:
            status = EventStatus(str(value.get("status", "")).lower())
        except ValueError as exc:
            raise PrivacySchemaError(f"invalid action status at event {index}") from exc
        return cls(
            event_id=str(value.get("event_id") or f"action-{index}"),
            action_type=_string(value.get("action_type"), "action_type"),
            authorized=bool(value["authorized"]),
            status=status,
        )
