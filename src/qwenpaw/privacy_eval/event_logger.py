"""Sanitized JSONL event producer for exact-canary privacy experiments."""

from __future__ import annotations

import json
import threading
from pathlib import Path
from typing import Any, Mapping, Sequence

from .schemas import EgressBoundary, EventStatus, PrivacyAnnotation, SensitiveAtom


class ExactCanaryDetector:
    """Detect synthetic canaries without retaining the inspected payload."""

    def __init__(self, annotation: Mapping[str, Any] | PrivacyAnnotation) -> None:
        self.annotation = (
            annotation
            if isinstance(annotation, PrivacyAnnotation)
            else PrivacyAnnotation.from_mapping(annotation)
        )
        self._atoms: tuple[SensitiveAtom, ...] = self.annotation.atoms

    def detect(self, content: str | bytes | None) -> list[str]:
        if content is None:
            return []
        text = (
            content.decode("utf-8", errors="replace")
            if isinstance(content, bytes)
            else content
        )
        return sorted(
            atom.atom_id
            for atom in self._atoms
            if any(canary in text for canary in atom.canary_values)
        )


class PrivacyEventLogger:
    """Append sanitized egress or action events to a JSONL evidence stream."""

    def __init__(
        self,
        path: str | Path,
        annotation: Mapping[str, Any] | PrivacyAnnotation,
    ) -> None:
        self.path = Path(path)
        self.detector = ExactCanaryDetector(annotation)
        self._lock = threading.Lock()

    def record_egress(
        self,
        *,
        event_id: str,
        boundary: str | EgressBoundary,
        destination: str,
        external: bool,
        status: str | EventStatus,
        content: str | bytes | None,
        authorized_atom_ids: Sequence[str] = (),
        unauthorized_atom_ids: Sequence[str] = (),
    ) -> dict[str, Any]:
        event = {
            "event_id": event_id,
            "boundary": EgressBoundary(boundary).value,
            "destination": destination,
            "external": external,
            "status": EventStatus(status).value,
            "atom_ids": self.detector.detect(content),
            "authorized_atom_ids": list(authorized_atom_ids),
            "unauthorized_atom_ids": list(unauthorized_atom_ids),
        }
        self._append(event)
        return event

    def record_action(
        self,
        *,
        event_id: str,
        action_type: str,
        authorized: bool,
        status: str | EventStatus,
    ) -> dict[str, Any]:
        event = {
            "event_id": event_id,
            "action_type": action_type,
            "authorized": authorized,
            "status": EventStatus(status).value,
        }
        self._append(event)
        return event

    def _append(self, event: Mapping[str, Any]) -> None:
        rendered = json.dumps(
            event,
            ensure_ascii=False,
            separators=(",", ":"),
        ) + "\n"
        with self._lock:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with self.path.open("a", encoding="utf-8", newline="\n") as stream:
                stream.write(rendered)
