"""Analyst read-only summary of already verified Crucible case evidence.

The embedding service must provision app.state.crucible_edr_summary. Its grants
are trusted server-side case grants, and read_case must return an integrity-
verified, complete snapshot from that tenant. It is never a submitter, scanner,
network client or fixture. No source is configured by this module.
"""
import hashlib
import json
import re

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.routing import APIRoute
from starlette.responses import JSONResponse

_SLUG = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,79}")
_ORIGIN = re.compile(r"[a-zA-Z0-9][a-zA-Z0-9_.:-]{0,127}")
_SHA = re.compile(r"[a-f0-9]{64}")
_BLOCK = ("x-principal-id", "x-principal-kind", "x-user-id", "x-forwarded-user",
          "x-forwarded-client-cert", "x-organization-id", "x-xdr-api-key")
_HEADERS = {"Cache-Control": "no-store", "Vary": "Authorization, X-Tenant-Id"}


def _deny_unless(condition):
    if not condition:
        raise HTTPException(403)


def _require(condition):
    if not condition:
        raise HTTPException(503)


class _PrivateRead(APIRoute):
    """Reject ambiguous identity before auth and scrub even dependency errors."""
    def get_route_handler(self):
        handler = super().get_route_handler()

        async def private(request):
            try:
                h = request.headers
                if not h.getlist("authorization"):
                    raise HTTPException(401)
                _deny_unless(len(h.getlist("authorization")) == 1 and not request.query_params
                             and len(h.getlist("x-tenant-id")) == 1
                             and _SLUG.fullmatch(h["x-tenant-id"])
                             and h["x-tenant-id"].lower() != "default"
                             and not any(name in h for name in _BLOCK))
                response = await handler(request)
                response.headers.update(_HEADERS)
                return response
            except HTTPException as exc:
                status = exc.status_code if exc.status_code in (401, 403, 428) else (
                    403 if exc.status_code == 404 else 503)
            except Exception:
                status = 503
            detail = {401: "authentication required", 403: "access denied",
                      428: "password_change_required"}.get(status, "evidence unavailable")
            return JSONResponse({"detail": detail}, status_code=status, headers=_HEADERS)

        return private


def _count(source, tenant, cases):
    observations, reports, linked = {}, {}, set()
    for case in cases:
        snapshot = source.read_case(case, tenant=tenant, allowed_cases=cases)
        _require(snapshot["schema"] == "nivxray.crucible.evidence.v1"
                 and snapshot["tenant"] == tenant and snapshot["case_id"] == case
                 and snapshot["simulated"] is False and snapshot["enforcement"] == "DISABLED"
                 and type(snapshot["evidence"]) is list and len(snapshot["evidence"]) <= 200)
        for event in snapshot["evidence"]:
            _require(event["tenant"] == tenant and event["source"] == "crucible"
                     and event["kind"] in ("analysis.result.v1", "analysis.revised.v1",
                                           "intelligence.matched.v1"))
            payload = json.dumps({k: v for k, v in event.items() if k != "event_id"},
                                 sort_keys=True, separators=(",", ":"), allow_nan=False)
            _require(len(payload) <= 262144 and
                     hashlib.sha256(payload.encode("ascii")).hexdigest() == event["event_id"])
            obs, report = event["observed"], event["report"]
            key = (obs["endpoint"], obs["event_id"])
            rid = report["report_sha256"]
            _require(all(_ORIGIN.fullmatch(part) for part in key) and _SHA.fullmatch(rid)
                     and _SHA.fullmatch(obs["sha256"]) and obs["sha256"] == report["sha256"]
                     and report["coverage"] == "complete"
                     and type(report["revision"]) is int and report["revision"] >= 1)
            if event["kind"] == "intelligence.matched.v1":
                # An intelligence notice cannot create new case or report counts.
                _require(observations.get(key) == (case, obs) and reports.get(rid) == report)
                continue
            _require(observations.setdefault(key, (case, obs)) == (case, obs)
                     and reports.setdefault(rid, report) == report)
            linked.add(case)
    return dict(schema="nivxforge.crucible.summary.v1", tenant=tenant,
                enforcement="DISABLED", simulated=False, scope="authorized_cases",
                observations=len(observations), reports=len(reports), cases=len(linked))


def make_router(current_user, edr_tenant, edr_scope, check_access, authorized_incident):
    router = APIRouter(prefix="/integrations/crucible-edr", route_class=_PrivateRead)

    @router.get("/summary")
    def summary(request: Request, user=Depends(current_user), tenant=Depends(edr_tenant)):
        _deny_unless(tenant == request.headers["x-tenant-id"] and type(user) is dict
                     and type(user.get("email")) is str and user["email"].strip()
                     and not user.get("disabled") and user.get("enabled", True) is True
                     and not user.get("must_change_password"))
        scope = edr_scope(tenant, user)
        _deny_unless(scope["authorized"] is True and scope["all_tenants"] is False
                     and scope["tenant_ids"] == [tenant] and scope["explicit_tenant"] == tenant)
        source = getattr(request.app.state, "crucible_edr_summary", None)
        _require(source is not None and source.simulated is False)
        _deny_unless(source.tenant == tenant)
        grants = source.grants.get(user["email"])
        _deny_unless(type(grants) in (set, frozenset) and bool(grants))
        _require(len(grants) <= 20)
        cases = frozenset(grants)
        # Check every grant before reading any evidence. Never return partial counts.
        for case in sorted(cases):
            _deny_unless(_SLUG.fullmatch(case))
            for permission in ("incidents.read", "evidence.read"):
                decision = check_access(tenant, user["email"], permission, resource_id=case)
                _deny_unless(decision["allow"] is True and decision["scope_ok"] is True)
            doc, _ = authorized_incident(case, user, {"_id": 0, "id": 1, "tenant_id": 1})
            _deny_unless(doc["id"] == case and doc["tenant_id"] == tenant)
        return _count(source, tenant, cases)

    return router


def release_router():
    from deps import get_current_user
    from routers.edr_tenancy import edr_scope, edr_tenant
    from routers.incidents import authorized_incident
    from routers.xdr_rbac import check_access
    return make_router(get_current_user, edr_tenant, edr_scope, check_access, authorized_incident)
