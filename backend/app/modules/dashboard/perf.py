"""طبقة الأداء والتخزين المؤقت — Phase 15."""
from __future__ import annotations

import json
import time
from collections.abc import Callable
from contextlib import suppress
from functools import wraps
from typing import Any

from app.core.clients import get_redis


def cached(key_prefix: str, ttl: int = 60) -> Any:
    """DECORATOR — يُخزّن 결과 دالة في Redis لمدة TTL ثانية."""
    def decorator(fn: Callable[..., Any]) -> Callable[..., Any]:
        @wraps(fn)
        async def wrapper(*args: Any, **kwargs: Any) -> Any:
            cache_key = f"perf:{key_prefix}:{':'.join(str(a) for a in args if isinstance(a, (str, int, float)))}"
            r = get_redis()
            if r:
                with suppress(Exception):
                    raw = await r.get(cache_key)
                    if raw:
                        return json.loads(raw)
            result = await fn(*args, **kwargs)
            if r and result is not None:
                with suppress(Exception):
                    await r.setex(cache_key, ttl, json.dumps(result, default=str))
            return result
        return wrapper
    return decorator


class PerformanceMonitor:
    """يقيس زمن تنفيذ العمليات."""

    def __init__(self, operation: str):
        self.operation = operation
        self.start = time.perf_counter()
        self.end: float | None = None

    def stop(self) -> float:
        self.end = time.perf_counter()
        return self.elapsed_ms()

    def elapsed_ms(self) -> float:
        end = time.perf_counter() if self.end is None else self.end
        return (end - self.start) * 1000

    def to_dict(self) -> dict[str, Any]:
        return {
            "operation": self.operation,
            "elapsed_ms": round(self.elapsed_ms(), 2),
            "timestamp": self.end or time.perf_counter(),
        }


async def measure_es_query(es_call: Callable[..., Any], *args: Any, **kwargs: Any) -> tuple[Any, float]:
    """يقيس زمن استعلام Elasticsearch."""
    start = time.perf_counter()
    try:
        result = await es_call(*args, **kwargs)
        elapsed = (time.perf_counter() - start) * 1000
        return result, elapsed
    except Exception:
        raise


def optimize_es_query(body: dict, size_cap: int = 10000) -> dict:
    """يُحسّن استعلام Elasticsearch للأداء."""
    if "size" in body and body["size"] > size_cap:
        body["size"] = size_cap
    if "track_total_hits" not in body:
        body["track_total_hits"] = True
    if body.get("track_total_hits") is True and body.get("size", 0) > 0:
        body["track_total_hits"] = 10000
    if "sort" not in body:
        body["sort"] = [{"@timestamp": {"order": "desc"}}]
    return body
