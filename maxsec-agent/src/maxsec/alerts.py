"""Alert sinks. Payloads are always redacted. Desktop/SMTP/Telegram are future opt-in sinks."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import TextIO

from maxsec.models import Finding, Severity, utcnow
from maxsec.redact import redact_obj


class Alerter:
    def __init__(self, min_severity: str = "high", console: bool = True, jsonl_path: str | Path | None = None,
                 stream: TextIO | None = None) -> None:
        self.floor = Severity.parse(min_severity).rank
        self.console = console
        self.jsonl_path = Path(jsonl_path) if jsonl_path else None
        self.stream = stream or sys.stderr
        self.sent: list[dict] = []

    def notify(self, findings: list[Finding], kind: str = "new_finding") -> int:
        n = 0
        for f in findings:
            if f.severity.rank < self.floor:
                continue
            self._emit({"ts": utcnow(), "kind": kind, "finding": redact_obj(f.to_dict())})
            n += 1
        return n

    def degraded(self, component: str, detail: str) -> None:
        self._emit({"ts": utcnow(), "kind": "degraded", "component": component, "detail": redact_obj(detail)})

    def _emit(self, payload: dict) -> None:
        self.sent.append(payload)
        if self.console:
            if payload["kind"] == "degraded":
                line = f"[maxsec] DEGRADED {payload['component']}: {payload['detail']}"
            else:
                f = payload["finding"]
                line = f"[maxsec] {f['severity'].upper()} {f['rule_id']} {f['title']} ({f['target']})"
            print(line, file=self.stream)
        if self.jsonl_path:
            self.jsonl_path.parent.mkdir(parents=True, exist_ok=True)
            with self.jsonl_path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(payload, sort_keys=True) + "\n")
