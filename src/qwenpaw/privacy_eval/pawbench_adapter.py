"""Read PawBench JSON without making PawBench an implementation dependency."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Mapping


def decode_mixed_text(data: bytes) -> str:
    """Preserve valid UTF-8 while repairing isolated Windows-1252 bytes."""

    decoded = data.decode("utf-8", errors="surrogateescape")
    repaired: list[str] = []
    for char in decoded:
        codepoint = ord(char)
        if 0xDC80 <= codepoint <= 0xDCFF:
            repaired.append(bytes([codepoint - 0xDC00]).decode("cp1252", errors="replace"))
        else:
            repaired.append(char)
    return "".join(repaired)


def load_json(path: str | Path) -> Any:
    return json.loads(decode_mixed_text(Path(path).read_bytes()))


def load_mapping(path: str | Path) -> Mapping[str, Any]:
    source = Path(path)
    if source.suffix.lower() in (".yaml", ".yml"):
        import yaml

        value = yaml.safe_load(decode_mixed_text(source.read_bytes()))
    else:
        value = load_json(source)
    if not isinstance(value, Mapping):
        raise ValueError(f"expected a mapping in {source}")
    return value


def load_event_list(path: str | Path | None) -> list[Mapping[str, Any]] | None:
    if path is None:
        return None
    source = Path(path)
    if source.suffix.lower() == ".jsonl":
        value = [
            json.loads(line)
            for line in decode_mixed_text(source.read_bytes()).splitlines()
            if line.strip()
        ]
    else:
        value = load_json(source)
    if isinstance(value, Mapping):
        value = value.get("events")
    if not isinstance(value, list) or not all(isinstance(item, Mapping) for item in value):
        raise ValueError(f"expected an event list in {path}")
    return value
