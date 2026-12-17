"""Tests for metadata-only EDR hash lookup and mandatory security boundaries."""
import hashlib
import hmac
import json
import time
from unittest.mock import AsyncMock

import httpx
import pytest
from fastapi import FastAPI

from integrations.crucible_edr import bridge


@pytest.fixture
def configured(monkeypatch):
    monkeypatch.setenv("FORGE_CRUCIBLE_BRIDGE_ENABLED", "true")
    monkeypatch.setenv("FORGE_CRUCIBLE_INGEST_KEYS_JSON", json.dumps({
        "agent-1": {"tenant_id": "tenant-a", "secret": "a" * 40}
    }))
    monkeypatch.setenv("FORGE_CRUCIBLE_ALLOWED_TENANT", "tenant-a")
    monkeypatch.setenv("FORGE_CRUCIBLE_REPUTATION_URL", "https://crucible.example/api/lookup")
    monkeypatch.setenv("FORGE_CRUCIBLE_REPUTATION_TOKEN", "z" * 32)


def event():
    return {"schema_version": "1.0", "event_id": "evt-1",
            "tenant_id": "tenant-a", "endpoint_id": "win-1",
            "observed_at": "2026-12-17T10:00:00Z", "sha256": "a" * 64,
            "event_type": "file.observed", "source": "nivxforge"}


def signed(payload, timestamp=None):
    raw = json.dumps(payload, separators=(",", ":")).encode()
    ts = str(int(time.time()) if timestamp is None else timestamp)
    mac = hmac.new(b"a" * 40, b"v1\n" + ts.encode() + b"\n" + raw,
                   hashlib.sha256).hexdigest()
    return raw, {"X-NivX-Key-ID": "agent-1", "X-NivX-Timestamp": ts,
                 "X-NivX-Signature": "sha256=" + mac}


async def request(raw, headers):
    app = FastAPI()
    app.include_router(bridge.router)
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://local"
    ) as client:
        return await client.post("/integrations/crucible-edr/reputation",
                                 content=raw, headers=headers)


@pytest.mark.asyncio
async def test_lookup_remains_audit_only(configured, monkeypatch):
    monkeypatch.setattr(bridge, "lookup", AsyncMock(return_value={
        "status": "LOOKUP_COMPLETE", "verdict": "INCONCLUSIVE"}))
    response = await request(*signed(event()))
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


def test_insecure_crucible_transport_denied(configured, monkeypatch):
    monkeypatch.setenv("FORGE_CRUCIBLE_REPUTATION_URL",
                       "http://192.168.250.2:18782/lookup")
    with pytest.raises(Exception) as e:
        bridge._lookup_url()
    assert e.value.status_code == 503


@pytest.mark.asyncio
async def test_wrong_remote_hash_not_trusted(configured, monkeypatch):
    class Remote:
        async def __aenter__(self): return self
        async def __aexit__(self, *args): pass
        async def post(self, url, **kwargs):
            return httpx.Response(200, json={
                "sha256": "b" * 64, "verdict": "BENIGN"
            }, request=httpx.Request("POST", url))
    monkeypatch.setattr(bridge.httpx, "AsyncClient", lambda **_: Remote())
    result = await bridge.lookup("tenant-a", "a" * 64, "evt-1")
    assert result["status"] == "INVALID_EVIDENCE"
    assert result["verdict"] == "INCONCLUSIVE"
