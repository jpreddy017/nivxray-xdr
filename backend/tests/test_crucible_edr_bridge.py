"""Tests for the scoped EDR connector and mandatory security boundaries."""
import hashlib
import hmac
import json
import time
from types import SimpleNamespace
from unittest.mock import Mock

import httpx
import pytest
from fastapi import FastAPI

from integrations.crucible_edr import bridge


@pytest.fixture
def configured(monkeypatch):
    monkeypatch.setenv("FORGE_CRUCIBLE_BRIDGE_ENABLED", "true")
    monkeypatch.setenv("FORGE_CRUCIBLE_INGEST_KEYS_JSON", json.dumps({
        "agent-1": {"tenant_id": "tenant-a", "secret": "a" * 40, "endpoint_id":"win-1",
                    "expires": int(time.time()) + 600}
    }))
    monkeypatch.setenv("FORGE_CRUCIBLE_ALLOWED_TENANT", "tenant-a")


def event():
    return {"schema_version": "1.0", "event_id": "evt-1",
            "tenant_id": "tenant-a", "endpoint_id": "win-1", "size": 1,
            "observed_at": "2026-12-17T10:00:00Z", "sha256": "a" * 64,
            "event_type": "file.observed", "source": "nivxforge"}


def signed(payload, timestamp=None):
    raw = json.dumps(payload, separators=(",", ":")).encode()
    ts = str(int(time.time()) if timestamp is None else timestamp)
    mac = hmac.new(b"a" * 40, b"v1\n" + ts.encode() + b"\n" + raw,
                   hashlib.sha256).hexdigest()
    return raw, {"X-NivX-Key-ID": "agent-1", "X-NivX-Timestamp": ts,
                 "X-NivX-Signature": "sha256=" + mac}


async def request(raw, headers, runtime=None):
    app = FastAPI()
    app.include_router(bridge.router)
    app.state.crucible_edr = runtime
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://local"
    ) as client:
        return await client.post("/integrations/crucible-edr/reputation",
                                 content=raw, headers=headers)


@pytest.mark.asyncio
async def test_lookup_remains_audit_only(configured, monkeypatch):
    runtime = SimpleNamespace(tenant="tenant-a", request=Mock(return_value={
        "state": "miss", "transfer_allowed": False, "duplicate": False,
        "size": 1, "sha256": "a"*64, "origin": "evt-1",
        "sighting": hashlib.sha256(b'["tenant-a","win-1","evt-1"]').hexdigest()}))
    response = await request(*signed(event()), runtime=runtime)
    runtime.request.assert_called_once()
    assert response.status_code == 200
    assert not response.json()["sample_submitted"]
    assert not response.json()["incident_created"]
    assert not response.json()["response_authorized"]


@pytest.mark.asyncio
async def test_cross_tenant_denied_even_with_spoofed_header(configured):
    e = event()
    e["tenant_id"] = "tenant-b"
    body, headers = signed(e)
    headers["X-Tenant-Id"] = "tenant-b"
    assert (await request(body, headers)).status_code == 403


@pytest.mark.asyncio
async def test_unsigned_tampering_rejected(configured):
    body, headers = signed(event())
    assert (await request(body + b" ", headers)).status_code == 401


@pytest.mark.asyncio
async def test_disabled_by_default(configured, monkeypatch):
    monkeypatch.delenv("FORGE_CRUCIBLE_BRIDGE_ENABLED")
    assert (await request(*signed(event()))).status_code == 404


def test_stale_authentication_denied(configured):
    body, headers = signed(event(), int(time.time()) - 301)
    with pytest.raises(Exception) as e:
        bridge.authenticate(headers, body)
    assert e.value.status_code == 401


def test_invalid_hash_and_url_not_accepted(configured):
    e = event()
    e["sha256"] = "bad"
    with pytest.raises(ValueError):
        bridge.FileObservation.model_validate(e)
    e = event()
    e["url"] = "https://attacker.example/"
    with pytest.raises(ValueError):
        bridge.FileObservation.model_validate(e)


@pytest.mark.asyncio
async def test_insecure_crucible_transport_denied(configured, monkeypatch):
    # The URL adapter was retired. A URL must not activate any transport.
    monkeypatch.setenv("FORGE_CRUCIBLE_REPUTATION_URL", "http://localhost/lookup")
    monkeypatch.setenv("FORGE_CRUCIBLE_REPUTATION_TOKEN", "z" * 32)
    assert (await request(*signed(event()))).status_code == 503


@pytest.mark.asyncio
async def test_wrong_remote_hash_not_trusted(configured):
    runtime = SimpleNamespace(tenant="tenant-a", request=Mock(return_value={
        "state":"complete", "sha256":"b"*64, "report_sha256":"c"*64, "verdict":"BENIGN"}))
    response = await request(*signed(event()), runtime=runtime)
    assert response.status_code == 502
    assert "BENIGN" not in response.text


def complete():
    return dict(state="complete", transfer_allowed=False, duplicate=False, origin="evt-1",
                size=1, sha256="a"*64, job_id="b"*32, verdict="INCONCLUSIVE",
                coverage="complete", report_sha256="c"*64, signature_epoch="pilot-v1",
                sighting=hashlib.sha256(b'["tenant-a","win-1","evt-1"]').hexdigest())


@pytest.mark.parametrize("change", [
    {"job_id": "x"}, {"transfer_allowed": True}, {"verdict": ""}, {"size": True},
    {"sha256": "d"*64}, {"origin": "other"}, {"coverage": "partial"},
    {"report_sha256": None}, {"signature_epoch": ""}, {"action": "isolate"},
    {"state": "pending"}, {"sighting": "0"*64}, {"duplicate": 1},
])
@pytest.mark.asyncio
async def test_untrusted_connector_result(configured, change):
    runtime = SimpleNamespace(tenant="tenant-a", request=Mock(return_value=complete()))
    assert (await request(*signed(event()), runtime=runtime)).status_code == 200
    runtime.request.return_value.update(change)
    res = await request(*signed(event()), runtime=runtime)
    assert res.status_code == 502
    assert "INCONCLUSIVE" not in res.text


def test_movement_between_operations_changes_signature_input():
    args = ("agent-1", "1781181433", b"{}")
    assert len({bridge.signing_input(operation, *args)
                for operation in ("reputation", "submissions", "status")}) == 3


@pytest.mark.asyncio
async def test_no_connector_error_leak(configured):
    runtime = SimpleNamespace(tenant="tenant-a", request=Mock(side_effect=RuntimeError("sensitive detail")))
    response = await request(*signed(event()), runtime=runtime)
    assert response.status_code == 503 and "sensitive" not in response.text
    assert response.headers["cache-control"] == "no-store"


def test_file_cap_including_base64():
    import base64
    from request_hardening import _MAX_BODY_BYTES
    size = 380 * 1024
    body = {"sighting": "b"*64, "content": base64.b64encode(bytes(size)).decode()}
    assert len(json.dumps(body)) <= bridge._TRANSFER_BODY <= _MAX_BODY_BYTES
    bridge.FileObservation.model_validate(dict(event(), size=size))
    with pytest.raises(ValueError):
        bridge.FileObservation.model_validate(dict(event(), size=size+1))
