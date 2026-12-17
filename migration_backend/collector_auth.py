"""Collector HMAC authentication and replay protection."""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import time
from dataclasses import dataclass
from typing import Iterable, Protocol


class ReplayStore(Protocol):
    def accept(self, collector_id: str, nonce: str, request_digest: str) -> bool: ...


class MemoryReplayStore:
    def __init__(self) -> None:
        self._seen: dict[tuple[str, str], str] = {}

    def accept(self, collector_id: str, nonce: str, request_digest: str) -> bool:
        key = (collector_id, nonce)
        previous = self._seen.get(key)
        if previous is not None:
            return previous == request_digest and False
        self._seen[key] = request_digest
        return True


class AuthenticationError(Exception):
    pass


@dataclass(frozen=True)
class CollectorKeys:
    active: str
    previous: str | None = None


def load_collector_keys(environment: str | None = None) -> dict[str, CollectorKeys]:
    raw = environment
    if raw is None:
        keyring_file = os.getenv("OT_SENTINEL_COLLECTOR_KEYS_FILE")
        if keyring_file:
            with open(keyring_file, "r", encoding="utf-8") as key_file:
                raw = key_file.read()
        else:
            raw = os.getenv("OT_SENTINEL_COLLECTOR_KEYS", "")
    if not raw:
        return {}
    document = json.loads(raw)
    return {
        str(collector_id): CollectorKeys(
            active=str(values["active"]),
            previous=str(values["previous"]) if values.get("previous") else None,
        )
        for collector_id, values in document.items()
    }


def canonical_request(method: str, path: str, timestamp: str, nonce: str, body: bytes) -> bytes:
    body_hash = hashlib.sha256(body).hexdigest()
    canonical = "\n".join((method.upper(), path, timestamp, nonce, body_hash))
    return canonical.encode("utf-8")


def verify_collector_request(
    *,
    collector_id: str,
    timestamp: str,
    nonce: str,
    signature: str,
    method: str,
    path: str,
    body: bytes,
    keys: dict[str, CollectorKeys],
    replay_store: ReplayStore,
    now: float | None = None,
    freshness_seconds: int = 300,
    max_body_bytes: int = 1024 * 1024,
) -> None:
    if len(body) > max_body_bytes:
        raise AuthenticationError("payload too large")
    if not collector_id or collector_id not in keys:
        raise AuthenticationError("unknown collector")
    try:
        timestamp_value = int(timestamp)
    except (TypeError, ValueError) as error:
        raise AuthenticationError("invalid timestamp") from error
    now_value = time.time() if now is None else now
    if abs(now_value - timestamp_value) > freshness_seconds:
        raise AuthenticationError("timestamp outside accepted window")
    if not nonce or len(nonce) > 128:
        raise AuthenticationError("invalid nonce")

    canonical = canonical_request(method, path, timestamp, nonce, body)
    request_digest = hashlib.sha256(canonical).hexdigest()
    collector_keys = keys[collector_id]
    candidates: Iterable[str] = (
        (collector_keys.active, collector_keys.previous)
        if collector_keys.previous
        else (collector_keys.active,)
    )
    valid = any(
        hmac.compare_digest(
            hmac.new(secret.encode("utf-8"), canonical, hashlib.sha256).hexdigest(),
            signature.lower(),
        )
        for secret in candidates
    )
    if not valid:
        raise AuthenticationError("invalid signature")
    if not replay_store.accept(collector_id, nonce, request_digest):
        raise AuthenticationError("replayed request")
