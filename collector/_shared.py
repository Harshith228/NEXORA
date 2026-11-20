"""Bridge to the shared NEXORA egress contract (`shared/contract.py` at the repository root).

The collector runs from `collector/`; the shared contract lives one directory up. Hashing, ids and wire bytes must
all use `shared.contract.canonical_json` so the bytes the collector hashes, the bytes it sends and the bytes the SaaS
hashes are identical (the former local `_canonical_json` used `ensure_ascii=False` and differed for non-ASCII text).
"""

from __future__ import annotations

import hashlib
import re
import sys
import uuid
from pathlib import Path
from typing import Any

try:  # pragma: no cover - import path depends on how the collector is launched
    from shared.contract import canonical_json
except ModuleNotFoundError:  # running from collector/: make the repository root importable
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from shared.contract import canonical_json

UUID4_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$")


def sha256_hex(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def stable_event_id(collector_id: str, candidate: dict[str, Any]) -> str:
    """Deterministic, UUIDv4-shaped id for one logical event.

    Derived from the collector id and the canonical candidate content (without any id), so the same logical event
    always gets the same id: retries reuse it, a re-read after a crash reproduces it, and an identical replay is
    recognised as a duplicate locally (outbox) and by the SaaS. Version/variant bits make it match the contract's
    UUIDv4 pattern.
    """
    body = {k: v for k, v in candidate.items() if k not in ("payload_id", "event_id")}
    digest = bytearray(hashlib.sha256(f"{collector_id}|{canonical_json(body)}".encode("utf-8")).digest()[:16])
    digest[6] = (digest[6] & 0x0F) | 0x40          # version 4
    digest[8] = (digest[8] & 0x3F) | 0x80          # RFC 4122 variant
    return str(uuid.UUID(bytes=bytes(digest)))


__all__ = ["canonical_json", "sha256_hex", "stable_event_id", "UUID4_RE"]
