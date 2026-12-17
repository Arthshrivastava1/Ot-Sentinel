import hashlib
import hmac

import pytest

from migration_backend.collector_auth import (
    AuthenticationError,
    CollectorKeys,
    MemoryReplayStore,
    canonical_request,
    verify_collector_request,
)


def signed_request(secret, *, now=1700000000, nonce="nonce-1"):
    body = b'{"readings":[{"source_id":"test"}]}'
    timestamp = str(now)
    canonical = canonical_request("POST", "/api/v1/collector/readings", timestamp, nonce, body)
    signature = hmac.new(secret.encode(), canonical, hashlib.sha256).hexdigest()
    return body, timestamp, nonce, signature


def test_valid_active_key():
    body, timestamp, nonce, signature = signed_request("active-secret")
    verify_collector_request(
        collector_id="collector-a",
        timestamp=timestamp,
        nonce=nonce,
        signature=signature,
        method="POST",
        path="/api/v1/collector/readings",
        body=body,
        keys={"collector-a": CollectorKeys("active-secret")},
        replay_store=MemoryReplayStore(),
        now=1700000000,
    )


def test_previous_key_during_rotation():
    body, timestamp, nonce, signature = signed_request("previous-secret", nonce="nonce-prev")
    verify_collector_request(
        collector_id="collector-a",
        timestamp=timestamp,
        nonce=nonce,
        signature=signature,
        method="POST",
        path="/api/v1/collector/readings",
        body=body,
        keys={"collector-a": CollectorKeys("active-secret", "previous-secret")},
        replay_store=MemoryReplayStore(),
        now=1700000000,
    )


@pytest.mark.parametrize(
    ("timestamp", "signature", "nonce", "now"),
    [
        ("1699990000", "0" * 64, "nonce-1", 1700000000),
        ("1700000000", "0" * 64, "nonce-1", 1700000000),
    ],
)
def test_timestamp_and_signature_fail(timestamp, signature, nonce, now):
    with pytest.raises(AuthenticationError):
        verify_collector_request(
            collector_id="collector-a",
            timestamp=timestamp,
            nonce=nonce,
            signature=signature,
            method="POST",
            path="/api/v1/collector/readings",
            body=b"{}",
            keys={"collector-a": CollectorKeys("active-secret")},
            replay_store=MemoryReplayStore(),
            now=now,
        )


def test_replay_is_rejected():
    body, timestamp, nonce, signature = signed_request("active-secret", nonce="nonce-replay")
    replay = MemoryReplayStore()
    arguments = dict(
        collector_id="collector-a",
        timestamp=timestamp,
        nonce=nonce,
        signature=signature,
        method="POST",
        path="/api/v1/collector/readings",
        body=body,
        keys={"collector-a": CollectorKeys("active-secret")},
        replay_store=replay,
        now=1700000000,
    )
    verify_collector_request(**arguments)
    with pytest.raises(AuthenticationError, match="replayed"):
        verify_collector_request(**arguments)


def test_oversized_payload_is_rejected():
    body = b"x" * (1024 * 1024 + 1)
    timestamp = "1700000000"
    nonce = "nonce-large"
    canonical = canonical_request("POST", "/api/v1/collector/readings", timestamp, nonce, body)
    signature = hmac.new(b"active-secret", canonical, hashlib.sha256).hexdigest()
    with pytest.raises(AuthenticationError, match="payload too large"):
        verify_collector_request(
            collector_id="collector-a",
            timestamp=timestamp,
            nonce=nonce,
            signature=signature,
            method="POST",
            path="/api/v1/collector/readings",
            body=body,
            keys={"collector-a": CollectorKeys("active-secret")},
            replay_store=MemoryReplayStore(),
            now=1700000000,
        )


def test_revoked_key_is_rejected():
    body, timestamp, nonce, signature = signed_request("revoked-secret", nonce="nonce-revoked")
    with pytest.raises(AuthenticationError, match="invalid signature"):
        verify_collector_request(
            collector_id="collector-a",
            timestamp=timestamp,
            nonce=nonce,
            signature=signature,
            method="POST",
            path="/api/v1/collector/readings",
            body=body,
            keys={"collector-a": CollectorKeys("active-secret")},
            replay_store=MemoryReplayStore(),
            now=1700000000,
        )
