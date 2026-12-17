"""NivXForge static pilot. No arbitrary URLs, inline endpoint actions or case creation."""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import time
from datetime import datetime, timezone
from typing import Callable, Literal

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from fastapi.concurrency import run_in_threadpool
from fastapi.routing import APIRoute
from pydantic import BaseModel, ConfigDict, Field, field_validator


class BridgeRoute(APIRoute):
    """Prevent upstream faults and dependency errors reaching the host's debug response."""
    def get_route_handler(self):
        dispatch = super().get_route_handler()

        async def guarded(request):
            try:
                response = await dispatch(request)
            except HTTPException as exc:
                raise HTTPException(exc.status_code, "bridge request refused",
                                    headers={"Cache-Control": "no-store"}) from None
            except Exception:
                raise HTTPException(503, "bridge unavailable", headers={"Cache-Control": "no-store"}) from None
            response.headers["Cache-Control"] = "no-store"
            return response
        return guarded


PREFIX = "/integrations/crucible-edr"
router = APIRouter(prefix=PREFIX, tags=["crucible-edr-bridge"], route_class=BridgeRoute)
_ID = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.:-]{0,127}")
_HASH = re.compile(r"[a-f0-9]{64}")
_MAX_BODY = 16_384
# Respect the existing host body cap including base64 and its JSON envelope.
_TRANSFER_BODY = 512 * 1024
_MAX_FILE = 380 * 1024
_MAX_SKEW = 300
_IDENTITY_HEADERS = ("x-tenant-id", "x-principal-id", "x-principal-kind", "x-user-id",
                     "x-forwarded-user", "x-forwarded-client-cert", "x-organization-id")


class FileObservation(BaseModel):
    model_config = ConfigDict(extra="forbid")
    schema_version: Literal["1.0"]
    event_id: str
    tenant_id: str
    endpoint_id: str
    observed_at: datetime
    sha256: str
    size: int = Field(strict=True, gt=0, le=_MAX_FILE)
    event_type: Literal["file.observed", "file.executed"]
    source: Literal["nivxforge"]
    process_guid: str = "unknown"
    ancestry: list[str] = Field(default_factory=list, max_length=8)
    signer: Literal["verified", "unverified", "unsigned", "unknown"] = "unknown"

    @field_validator("event_id", "tenant_id", "endpoint_id", "process_guid")
    @classmethod
    def valid_id(cls, value):
        if not _ID.fullmatch(value):
            raise ValueError("invalid identifier")
        return value

    @field_validator("sha256")
    @classmethod
    def valid_hash(cls, value):
        if not _HASH.fullmatch(value.lower()):
            raise ValueError("invalid SHA-256")
        return value.lower()

    @field_validator("observed_at", mode="before")
    @classmethod
    def aware_time(cls, value):
        if not isinstance(value, str) or not re.fullmatch(
                r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,6})?Z", value):
            raise ValueError("UTC observation required")
        return datetime.fromisoformat(value)

    def project(self):
        if (any(not _ID.fullmatch(p) or p == "unknown" for p in self.ancestry)
                or (self.ancestry and self.process_guid == "unknown")
                or len(set([self.process_guid, *self.ancestry])) != 1 + len(self.ancestry)):
            raise ValueError("invalid ancestry")
        return dict(event_id=self.event_id, endpoint=self.endpoint_id, size=self.size,
                    observed_at=self.observed_at.astimezone(timezone.utc).isoformat().replace("+00:00", "Z"),
                    sha256=self.sha256, kind=self.event_type.replace(".", "_"),
                    process=self.process_guid, ancestry=self.ancestry, signer=self.signer)


def _unique(pairs):
    obj = {}
    for k, v in pairs:
        if k in obj:
            raise ValueError("ambiguous key")
        obj[k] = v
    return obj


def _keys():
    try:
        data = json.loads(os.environ.get("FORGE_CRUCIBLE_INGEST_KEYS_JSON", ""), object_pairs_hook=_unique)
        if not isinstance(data, dict) or not data:
            raise ValueError
        secrets = set()
        for key, item in data.items():
            if (not _ID.fullmatch(key) or type(item) is not dict
                    or set(item) != {"tenant_id", "endpoint_id", "secret", "expires"}
                    or not _ID.fullmatch(item["tenant_id"]) or not _ID.fullmatch(item["endpoint_id"])
                    or type(item["expires"]) is not int or type(item["secret"]) is not str
                    or len(item["secret"]) < 32 or item["secret"] in secrets):
                raise ValueError
            secrets.add(item["secret"])
        return data
    except (ValueError, TypeError, RecursionError):
        raise HTTPException(503, "bridge credentials not configured") from None


def signing_input(op, key_id, timestamp, body):
    if op == "reputation":
        return b"v1\n" + timestamp.encode("ascii") + b"\n" + body
    if op not in ("status", "submissions"):
        raise ValueError("unknown operation")
    return f"v2\nPOST\n{PREFIX}/{op}\n{key_id}\n{timestamp}\n".encode("ascii") + body


def authenticate(headers, body: bytes, now: Callable[[], float] = time.time, *, op="reputation"):
    if not 0 < len(body) <= (_TRANSFER_BODY if op == "submissions" else _MAX_BODY):
        raise HTTPException(413, "invalid event size")
    if any(h in headers for h in _IDENTITY_HEADERS):
        raise HTTPException(403, "identity header denied")
    names = ("X-NivX-Key-ID", "X-NivX-Timestamp", "X-NivX-Signature")
    if hasattr(headers, "getlist") and any(len(headers.getlist(h)) != 1 for h in names):
        raise HTTPException(401, "ambiguous authentication")
    key_id, stamp, signature = (headers.get(h, "") for h in names)
    entry = _keys().get(key_id)
    instant = now()
    if (not entry or entry["expires"] <= instant or not re.fullmatch(r"[0-9]{10,11}", stamp)
            or abs(instant - int(stamp)) > _MAX_SKEW
            or not re.fullmatch(r"sha256=[a-fA-F0-9]{64}", signature)):
        raise HTTPException(401, "invalid authentication")
    mac = hmac.new(entry["secret"].encode(), signing_input(op, key_id, stamp, body), hashlib.sha256)
    if not hmac.compare_digest(signature.lower(), "sha256=" + mac.hexdigest()):
        raise HTTPException(401, "invalid authentication")
    if entry["tenant_id"] != os.environ.get("FORGE_CRUCIBLE_ALLOWED_TENANT"):
        raise HTTPException(403, "tenant disabled")
    return entry["tenant_id"], entry["endpoint_id"], key_id


def _enabled():
    if os.environ.get("FORGE_CRUCIBLE_BRIDGE_ENABLED", "").lower() != "true":
        raise HTTPException(404, "not found")


def _runtime(request):
    runtime = getattr(request.app.state, "crucible_edr", None)
    if runtime is None or runtime.tenant != os.environ.get("FORGE_CRUCIBLE_ALLOWED_TENANT"):
        raise HTTPException(503, "connector unavailable")
    return runtime


async def _signed(request, op):
    _enabled()
    limit = _TRANSFER_BODY if op == "submissions" else _MAX_BODY
    headers = request.headers
    if ("content-encoding" in headers or len(headers.getlist("content-length")) > 1
            or ("transfer-encoding" in headers and "content-length" in headers)):
        raise HTTPException(400, "invalid framing")
    raw = bytearray()
    async for part in request.stream():
        if len(raw) + len(part) > limit:
            raise HTTPException(413, "invalid event size")
        raw.extend(part)
    tenant, endpoint, key = authenticate(headers, bytes(raw), op=op)
    try:
        data = json.loads(raw.decode("utf-8"), object_pairs_hook=_unique)
        if type(data) is not dict:
            raise ValueError
        if op == "reputation":
            obs = FileObservation.model_validate(data)
            if (obs.tenant_id, obs.endpoint_id) != (tenant, endpoint):
                raise HTTPException(403, "source binding denied")
            data = obs.project()
        else:
            expected = {"sighting", "content"} if op == "submissions" else {"sighting"}
            if set(data) != expected or not _HASH.fullmatch(data["sighting"]):
                raise ValueError
    except (TypeError, ValueError, RecursionError):
        raise HTTPException(422, "invalid event") from None
    return _runtime(request), tenant, endpoint, key, data


def validate_result(result, tenant, endpoint, op, body):
    """Check the gateway contract before exposing anything to an endpoint."""
    if type(result) is not dict:
        raise ValueError("invalid result")
    required = {"sighting", "state", "transfer_allowed", "origin", "sha256", "size"}
    complete = {"job_id", "verdict", "coverage", "signature_epoch", "report_sha256"}
    state = result.get("state")
    if state not in ("miss", "pending", "complete", "stale", "integrity-review",
                     "admission-unconfirmed", "incomplete-evidence", "stale-evidence"):
        raise ValueError("invalid state")
    if state == "complete":
        required.update(complete)
    flag = {"reputation": "duplicate", "submissions": "submitted", "status": None}[op]
    if flag:
        required.add(flag)
    if (set(result) != required or (flag and type(result[flag]) is not bool)
            or type(result["transfer_allowed"]) is not bool
            or (state != "miss" and result["transfer_allowed"])
            or type(result["size"]) is not int or not 0 < result["size"] <= _MAX_FILE
            or not _HASH.fullmatch(result["sha256"]) or not _ID.fullmatch(result["origin"])):
        raise ValueError("invalid projection")
    ids = [tenant, endpoint, result["origin"]]
    sid = hashlib.sha256(json.dumps(ids, separators=(",", ":")).encode("ascii")).hexdigest()
    if (result["sighting"] != sid or (op != "reputation" and body["sighting"] != sid)
            or (op == "reputation" and any(result[k] != body[src] for k, src in
                (("origin", "event_id"), ("size", "size"), ("sha256", "sha256"))))):
        raise ValueError("invalid event binding")
    if state == "complete" and (not _HASH.fullmatch(result["report_sha256"])
            or not re.fullmatch(r"[0-9a-f]{32}", result["job_id"])
            or not _ID.fullmatch(result["signature_epoch"]) or not _ID.fullmatch(result["verdict"])
            or result["coverage"] != "complete"):
        raise ValueError("invalid evidence")


async def _handle(request, op):
    runtime, tenant, endpoint, key, body = await _signed(request, op)
    result = await run_in_threadpool(runtime.request, key, endpoint, op, body)
    try:
        validate_result(result, tenant, endpoint, op, body)
    except (TypeError, ValueError, KeyError):
        raise HTTPException(502, "invalid evidence") from None
    return dict(tenant_id=tenant, endpoint_id=endpoint, event_id=body.get("event_id"),
                result=result, sample_submitted=result.get("submitted") is True,
                incident_created=False, response_authorized=False, enforcement="DISABLED")


@router.post("/reputation")
async def reputation(request: Request):
    return await _handle(request, "reputation")


@router.post("/submissions")
async def submit(request: Request):
    return await _handle(request, "submissions")


@router.post("/status")
async def status(request: Request):
    return await _handle(request, "status")


def analyst_router(current_user, *, authorize_case=None):
    """Install only with the existing verified session dependency and server-side case grants."""
    view = APIRouter(prefix=PREFIX, route_class=BridgeRoute)

    async def load(request, response, user, case_id, sha=None):
        _enabled()
        selected = request.headers.getlist("x-tenant-id")
        if (any(h in request.headers for h in _IDENTITY_HEADERS if h != "x-tenant-id")
                or len(selected)>1 or (selected and authorize_case is None)
                or len(request.headers.getlist("authorization")) != 1
                or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,79}", case_id)
                or not isinstance(user, dict) or user.get("must_change_password")
                or user.get("disabled") or not user.get("email")
                or (sha is not None and not _HASH.fullmatch(sha))):
            raise HTTPException(403, "case denied")
        if authorize_case is not None:
            scoped = await authorize_case(request, user, case_id)
            if (not isinstance(scoped, dict) or scoped.get("email") != user["email"]
                    or not scoped.get("tenant_id") or (selected and selected != [scoped["tenant_id"]])):
                raise HTTPException(403, "case denied")
            user = scoped
        response.headers["Cache-Control"] = "no-store"
        return await run_in_threadpool(_runtime(request).analyst, user, case_id, sha)

    @view.get("/cases/{case_id}")
    async def case(case_id: str, request: Request, response: Response, user=Depends(current_user)):
        return await load(request, response, user, case_id)

    @view.get("/cases/{case_id}/reports/{sha}")
    async def report(case_id: str, sha: str, request: Request, response: Response, user=Depends(current_user)):
        return await load(request, response, user, case_id, sha)

    return view
