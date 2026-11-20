"""Opt-in, read-only log tailer: brings customer-environment log lines (e.g. failed logins) into the local stream.

LOG_TAIL_PATHS = "host=path[;host=path...]"   e.g.  banking-app=/var/log/banking/auth.log;postgres=/var/log/pg.log
Each NEW line appended to a file becomes one stream record {"ts", "host", "log_line"}. The line is then handled by
the normal pipeline: local redaction (secrets never leave), failed-login detection, deny-by-default allow-list and the
contract gate — raw log text is never sent to the SaaS. Files are only read; offsets survive restarts
(data/log_tail_offsets.json); rotation/truncation restarts at the beginning of the new file.
"""

from __future__ import annotations

import json
import threading
from datetime import datetime, timezone
from pathlib import Path

import config

MAX_LINE = 4096


def parse_paths(spec: str) -> list[tuple[str, Path]]:
    out = []
    for item in (spec or "").replace(",", ";").split(";"):
        item = item.strip()
        if not item:
            continue
        host, sep, path = item.partition("=")
        if not sep:                                  # bare path: use the file stem as the host name
            host, path = Path(item).stem, item
        out.append((host.strip(), Path(path.strip())))
    return out


class LogTailer:
    def __init__(self, sources: list[tuple[str, Path]], stream_path: str | Path, offsets_path: str | Path) -> None:
        self.sources = sources
        self.stream_path = Path(stream_path)
        self.offsets_path = Path(offsets_path)
        self.offsets: dict[str, int] = self._load()

    def _load(self) -> dict[str, int]:
        try:
            return {k: int(v) for k, v in json.loads(self.offsets_path.read_text(encoding="utf-8")).items()}
        except (OSError, ValueError):
            return {}

    def _save(self) -> None:
        self.offsets_path.parent.mkdir(parents=True, exist_ok=True)
        self.offsets_path.write_text(json.dumps(self.offsets), encoding="utf-8")

    def poll_once(self) -> int:
        """Append any new complete lines from every configured file. Returns the number of records written."""
        written = 0
        records = []
        for host, path in self.sources:
            key = str(path)
            try:
                size = path.stat().st_size
            except OSError:
                continue
            offset = self.offsets.get(key, 0)
            if size < offset:                         # rotated / truncated
                offset = 0
            if size == offset:
                continue
            with path.open("rb") as handle:           # read-only
                handle.seek(offset)
                chunk = handle.read(size - offset)
            complete, _, _rest = chunk.rpartition(b"\n")
            if not complete and not chunk.endswith(b"\n"):
                continue                               # wait for the line to be completed
            self.offsets[key] = offset + len(complete) + 1
            now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            for raw in complete.split(b"\n"):
                line = raw.decode("utf-8", errors="replace").strip()[:MAX_LINE]
                if line:
                    records.append({"ts": now, "host": host, "origin": "real", "log_line": line})
        if records:
            self.stream_path.parent.mkdir(parents=True, exist_ok=True)
            with self.stream_path.open("a", encoding="utf-8") as stream:
                for record in records:
                    stream.write(json.dumps(record, sort_keys=True) + "\n")
            written = len(records)
        if records or any(str(p) in self.offsets for _, p in self.sources):
            self._save()
        return written

    def run(self, stop_event: threading.Event, interval_s: float = 1.0) -> None:
        while not stop_event.is_set():
            self.poll_once()
            stop_event.wait(interval_s)


def from_config() -> LogTailer | None:
    sources = parse_paths(config.LOG_TAIL_PATHS)
    if not sources:
        return None
    return LogTailer(sources, config.STREAM_PATH, Path(config.STREAM_PATH).parent / "log_tail_offsets.json")
