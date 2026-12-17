"""Read-only HTTP contract. The in-memory test provider never ships with the route."""
import copy
import hashlib
import json
from types import SimpleNamespace
from unittest.mock import Mock, call

import pytest
from fastapi import FastAPI, HTTPException, Request
from fastapi.testclient import TestClient

from routers.crucible_edr_summary import make_router


PATH = "/api/integrations/crucible-edr/summary"
GOOD = {"Authorization": "Bearer local-test", "X-Tenant-Id": "t-a"}
EMAIL = "analyst@example.invalid"


def bind(event):
    payload = {k: v for k, v in event.items() if k != "event_id"}
    data = json.dumps(payload, sort_keys=True, separators=(",", ":"))
    return dict(payload, event_id=hashlib.sha256(data.encode()).hexdigest())


def result():
    return bind(dict(tenant="t-a", source="crucible", kind="analysis.result.v1",
                     observed=dict(endpoint="ep-1", event_id="file-1", sha256="1" * 64),
                     report=dict(report_sha256="2" * 64, sha256="1" * 64,
                                 coverage="complete", revision=1)))


@pytest.fixture
def lab():
    def user(request: Request):
        if request.headers.get("authorization") != GOOD["Authorization"]:
            raise HTTPException(401, "sensitive token missing")
        return state.user

    def tenant(request: Request):
        if not state.active or request.headers.get("x-tenant-id") != "t-a":
            raise HTTPException(403, "sensitive tenant reason")
        return "t-a"

    def scope(selected, principal):
        assert selected == "t-a" and principal == state.user
        return state.scope

    incident = Mock(return_value=({"id": "case-1", "tenant_id": "t-a"}, {}))
    permission = Mock(return_value={"allow": True, "scope_ok": True})
    snapshot = dict(schema="nivxray.crucible.evidence.v1", case_id="case-1",
                    simulated=False, enforcement="DISABLED", tenant="t-a", evidence=[result()])
    provider = SimpleNamespace(
        simulated=False, tenant="t-a", grants={EMAIL: {"case-1"}},
        read_case=Mock(return_value=snapshot))
    state = SimpleNamespace(user={"email": EMAIL}, active=True, snapshot=snapshot,
                            provider=provider, incident=incident, permission=permission,
                            scope=dict(authorized=True, all_tenants=False, tenant_ids=["t-a"],
                                       explicit_tenant="t-a"))
    app = FastAPI()
    app.include_router(make_router(user, tenant, scope, permission, incident), prefix="/api")
    app.state.crucible_edr_summary = provider
    state.app = app
    with TestClient(app) as client:
        state.client = client
        yield state


def read(lab, code=200, headers=GOOD, suffix=""):
    response = lab.client.get(PATH + suffix, headers=headers)
    assert response.status_code == code
    assert response.headers["Cache-Control"] == "no-store"
    assert all(word not in response.text for word in
               ("case-1", "sensitive", "file-1", EMAIL, "ep-1", "2" * 64))
    if code != 200:
        assert set(response.json()) == {"detail"}
    return response.json()


def test_summary_counts_distinct_verified_reports_and_observations(lab):
    event = result()
    notice = bind(dict(event, kind="intelligence.matched.v1"))
    second = bind(dict(event, observed=dict(event["observed"], event_id="file-2")))
    lab.snapshot["evidence"].extend([event, notice, second])
    assert read(lab) == dict(schema="nivxforge.crucible.summary.v1", tenant="t-a",
                             scope="authorized_cases", simulated=False, enforcement="DISABLED",
                             reports=1, cases=1, observations=2)
    assert lab.permission.call_args_list == [
        call("t-a", EMAIL, "incidents.read", resource_id="case-1"),
        call("t-a", EMAIL, "evidence.read", resource_id="case-1"),
    ]
    lab.incident.assert_called_once_with("case-1", lab.user, {"_id": 0, "id": 1, "tenant_id": 1})
    lab.provider.read_case.assert_called_once_with("case-1", tenant="t-a",
                                                   allowed_cases=frozenset({"case-1"}))


def test_empty_is_distinct_from_unprovisioned(lab):
    lab.snapshot["evidence"] = []
    response = read(lab)
    assert all(response[k] == 0 for k in ("reports", "observations", "cases"))
    del lab.app.state.crucible_edr_summary
    read(lab, 503)


@pytest.mark.parametrize("headers,status", [
    ({}, 401), ({**GOOD, "Authorization": "Bearer wrong"}, 401),
    ({"Authorization": GOOD["Authorization"]}, 403),
    ({**GOOD, "X-Tenant-Id": "default"}, 403), ({**GOOD, "X-Tenant-Id": "t-b"}, 403),
    ({**GOOD, "X-Principal-Id": EMAIL}, 403), ({**GOOD, "X-XDR-API-Key": "other"}, 403),
    (list(GOOD.items()) + [("Authorization", GOOD["Authorization"])], 403),
    (list(GOOD.items()) + [("x-tenant-id", "t-a")], 403),
])
def test_caller_identity(lab, headers, status):
    read(lab, status, headers)
    lab.provider.read_case.assert_not_called()


@pytest.mark.parametrize("case", [
    "inactive", "disabled", "scope", "rbac", "scope_filter", "foreign_case",
    "grant", "provider_tenant", "password", "query", "revoked", "evidence_restricted",
])
def test_disallowed_before_evidence_read(lab, case):
    if case == "inactive":
        lab.active = False
    elif case == "disabled":
        lab.user["disabled"] = True
    elif case == "scope":
        lab.scope["all_tenants"] = True
    elif case == "rbac":
        lab.permission.return_value["allow"] = False
    elif case == "evidence_restricted":
        lab.permission.side_effect = [lab.permission.return_value, {"allow": False}]
    elif case == "scope_filter":
        lab.permission.return_value["scope_ok"] = False
    elif case == "foreign_case":
        lab.incident.return_value[0]["tenant_id"] = "t-b"
    elif case == "grant":
        lab.provider.grants.clear()
    elif case == "provider_tenant":
        lab.provider.tenant = "t-b"
    elif case == "password":
        lab.user["must_change_password"] = True
    elif case == "revoked":
        lab.provider.grants[EMAIL].add("case-2")
        lab.incident.side_effect = [lab.incident.return_value, HTTPException(404, "sensitive")]
    read(lab, 403, suffix="?case=other" if case == "query" else "")
    lab.provider.read_case.assert_not_called()


@pytest.mark.parametrize("field,value", [
    ("tenant", "t-b"), ("case_id", "case-2"), ("simulated", True),
    ("simulated", 0), ("enforcement", "QUEUED"), ("schema", "wrong"),
])
def test_invalid_snapshot(lab, field, value):
    lab.snapshot[field] = value
    read(lab, 503)


@pytest.mark.parametrize("field,value", [
    ("source", "crucible-dev"), ("tenant", "t-b"), ("kind", "future.unknown"),
    ("coverage", "partial"), ("sha256", "4" * 64), ("report_sha256", None),
])
def test_bound_invalid_evidence(lab, field, value):
    item = result()
    (item if field in item else item["report"])[field] = value
    lab.snapshot["evidence"] = [bind(item)]
    read(lab, 503)


def test_tamper_or_conflicting_copy_has_no_partial_counts(lab):
    second = copy.deepcopy(lab.snapshot["evidence"][0])
    second["report"]["revision"] = 2
    lab.snapshot["evidence"].append(second)
    read(lab, 503)
    lab.snapshot["evidence"][-1] = bind(second)
    read(lab, 503)


def test_fixture_or_unavailable_source(lab):
    lab.provider.simulated = True
    read(lab, 503)
    lab.provider.read_case.assert_not_called()
    lab.provider.simulated = False
    lab.provider.read_case.side_effect = RuntimeError("sensitive provider details")
    read(lab, 503)


def test_get_only(lab):
    assert lab.client.post(PATH, headers=GOOD).status_code == 405
    lab.provider.read_case.assert_not_called()
