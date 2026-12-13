from __future__ import annotations

import os
import re
from dataclasses import dataclass

TRACEPARENT_RE = re.compile(r"^00-([0-9a-f]{32})-([0-9a-f]{16})-[0-9a-f]{2}$")


@dataclass(frozen=True)
class TraceContext:
    trace_id: str
    span_id: str
    traceparent: str


def parse_or_create_trace_context(existing: str | None = None) -> TraceContext:
    span_id = os.urandom(8).hex()
    if existing:
        match = TRACEPARENT_RE.match(existing.strip().lower())
        if match and match.group(1) != "0" * 32 and match.group(2) != "0" * 16:
            trace_id = match.group(1)
            return TraceContext(
                trace_id=trace_id,
                span_id=span_id,
                traceparent=f"00-{trace_id}-{span_id}-01",
            )
    trace_id = os.urandom(16).hex()
    return TraceContext(
        trace_id=trace_id,
        span_id=span_id,
        traceparent=f"00-{trace_id}-{span_id}-01",
    )
