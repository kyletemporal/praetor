"""SIEM mirror for AuditEvents. Temporal history remains the authoritative audit trail;
this is a convenience copy in JSONL (file or stdout) for log pipelines."""

from __future__ import annotations

import sys
import threading
from pathlib import Path

from praetor.domain.models import AuditEvent

_lock = threading.Lock()


class AuditSink:
    def __init__(self, path: str | None = None) -> None:
        self.path = Path(path) if path else None

    def emit(self, ev: AuditEvent) -> None:
        line = ev.model_dump_json() + "\n"
        with _lock:
            if self.path is None:
                sys.stdout.write(line)
                sys.stdout.flush()
            else:
                self.path.parent.mkdir(parents=True, exist_ok=True)
                with self.path.open("a", encoding="utf-8") as fh:
                    fh.write(line)
