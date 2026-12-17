"""Fail-closed authenticated hash-first NivXForge -> Crucible lookup.

No sample upload, endpoint action, incident creation, or implied live API
compatibility. All settings are FORGE_-namespaced and disabled by default.
"""
from __future__ import annotations
import hashlib
import hmac
import json
import os
import re
import time
from datetime import datetime
from typing import Any, Callable
from urllib.parse import urlsplit
import httpx
from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field, field_validator

router = APIRouter(prefix="/integrations/crucible-edr", tags=["crucible-edr-bridge"])
_HASH = re.compile(r"^[a-fA-F0-9]{64}$")
_ID = re.compile(r"^[a-zA-Z0-9_.:-]{1,128}$")
_MAX_BODY = 16_384
_MAX_SKEW = 300


class FileObservation(BaseModel):
    """Metadata only: no sample bytes, arbitrary paths or destination URLs."""
    model_config = ConfigDict(extra="forbid")
    schema_version: str = Field(pattern=r"^1\.0$")
    event_id: str
    tenant_id: str
    endpoint_id: str
    observed_at: datetime
    sha256: str
    event_type: str = Field(pattern=r"^(file\.observed|file\.executed)$")
    source: str = Field(min_length=1, max_length=64)
    filename: str | None = Field(default=None, max_length=260)
    process_guid: str | None = Field(default=None, max_length=128)

    @field_validator("event_id", "tenant_id", "endpoint_id")
    @classmethod
    def valid_id(cls, value: str) -> str:
        if not _ID.fullmatch(value):
            raise ValueError("invalid identifier")
        return value

    @field_validator("sha256")
    @classmethod
    def valid_hash(cls, value: str) -> str:
        if not _HASH.fullmatch(value):
            raise ValueError("invalid SHA-256")
        return value.lower()

    @field_validator("observed_at")
    @classmethod
    def aware_time(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("observed_at requires timezone")
        return value


def _keys() -> dict[str, dict[str, str]]:
    try:
        data = json.loads(os.environ.get("FORGE_CRUCIBLE_INGEST_KEYS_JSON", ""))
        if not isinstance(data, dict) or not data:
            raise ValueError
        for key_id, item in data.items():
            if (not isinstance(key_id, str) or not _ID.fullmatch(key_id)
                    or not isinstance(item, dict)
                    or not isinstance(item.get("tenant_id"), str)
                    or not _ID.fullmatch(item["tenant_id"])
                    or not isinstance(item.get("secret"), str)
                    or len(item["secret"]) < 32):
                raise ValueError
        return data
    except (ValueError, TypeError):
        raise HTTPException(503, "bridge credentials not configured") from None


def authenticate(headers: Any, body: bytes,
                 now: Callable[[], float] = time.time) -> str:
    """Tenant identity comes ONLY from a server-held signing key."""
    if not (0 < len(body) <= _MAX_BODY):
        raise HTTPException(413, "invalid event body size")
    keys = _keys()
    key_id = headers.get("X-NivX-Key-ID", "")
    timestamp = headers.get("X-NivX-Timestamp", "")
    signature = headers.get("X-NivX-Signature", "")
    try:
        if not re.fullmatch(r"[0-9]{10,11}", timestamp):
            raise ValueError
        seconds = int(timestamp)
        if abs(now() - seconds) > _MAX_SKEW:
            raise ValueError
    except (ValueError, TypeError):
        raise HTTPException(401, "invalid authentication") from None
    entry = keys.get(key_id)
    if entry is None or not re.fullmatch(r"sha256=[a-fA-F0-9]{64}", signature):
        raise HTTPException(401, "invalid authentication")
    message = b"v1\n" + timestamp.encode("ascii") + b"\n" + body
    expected = "sha256=" + hmac.new(
        entry["secret"].encode("utf-8"), message, hashlib.sha256
    ).hexdigest()
    if not hmac.compare_digest(signature.lower(), expected):
        raise HTTPException(401, "invalid authentication")
    return entry["tenant_id"]


def _lookup_url() -> str:
    url = os.environ.get("FORGE_CRUCIBLE_REPUTATION_URL", "")
    parsed = urlsplit(url)
    if (parsed.scheme != "https" or not parsed.hostname or parsed.username
            or parsed.password or parsed.fragment or parsed.query):
        raise HTTPException(503, "Crucible HTTPS endpoint not configured")
    return url


async def lookup(tenant: str, sha256: str, event_id: str) -> dict[str, Any]:
    # For pilot: ONLY one explicitly scoped tenant may be configured. A
    # dedicated token is required for each tenant before multi-tenant use.
    allowed = os.environ.get("FORGE_CRUCIBLE_ALLOWED_TENANT", "")
    if not allowed or tenant != allowed:
        raise HTTPException(403, "tenant not enabled for Crucible lookup")
    token = os.environ.get("FORGE_CRUCIBLE_REPUTATION_TOKEN", "")
    if len(token) < 24:
        raise HTTPException(503, "Crucible service token not configured")
    url = _lookup_url()
    try:
        async with httpx.AsyncClient(
            timeout=5, follow_redirects=False, trust_env=False
        ) as client:
            response = await client.post(
                url, json={"sha256": sha256},
                headers={"Authorization": f"Bearer {token}",
                         "X-NivX-Correlation-ID": event_id,
                         "Accept": "application/json"},
            )
        response.raise_for_status()
        data = response.json()
    except (httpx.HTTPError, ValueError):
        return {"status": "UNAVAILABLE", "verdict": "INCONCLUSIVE",
                "analysis_id": None}
    if not isinstance(data, dict) or str(data.get("sha256", "")).lower() != sha256:
        return {"status": "INVALID_EVIDENCE", "verdict": "INCONCLUSIVE",
                "analysis_id": None}
    verdict = str(data.get("verdict", "INCONCLUSIVE")).upper()
    if verdict not in {"MALICIOUS", "SUSPICIOUS", "BENIGN", "INCONCLUSIVE"}:
        verdict = "INCONCLUSIVE"
    return {"status": "LOOKUP_COMPLETE", "verdict": verdict,
            "analysis_id": str(data["analysis_id"])[:128]
                 if data.get("analysis_id") else None,
            "authority": "UNVALIDATED_REMOTE_LOOKUP",
            "enforcement": "DISABLED"}


@router.post("/reputation")
async def reputation(request: Request) -> dict[str, Any]:
    if os.environ.get("FORGE_CRUCIBLE_BRIDGE_ENABLED", "").lower() != "true":
        raise HTTPException(404, "not found")
    raw = await request.body()
    tenant = authenticate(request.headers, raw)
    try:
        observation = FileObservation.model_validate_json(raw)
    except ValueError:
        raise HTTPException(422, "invalid event") from None
    if observation.tenant_id != tenant:
        raise HTTPException(403, "tenant mismatch")
    result = await lookup(tenant, observation.sha256, observation.event_id)
    return {"event_id": observation.event_id, "tenant_id": tenant,
            "endpoint_id": observation.endpoint_id, "sha256": observation.sha256,
            "result": result, "sample_submitted": False,
            "incident_created": False, "response_authorized": False}
