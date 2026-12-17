"""Composition seam for a tenant-scoped gateway and authorized investigation service."""
import hashlib
import json
import re
from fastapi import HTTPException


class Investigation:
    def __init__(self, *, tenant, bindings, grants, exchange, read_case, read_report, audit):
        # Only configuration from the service composition root. No HTTP-configurable destinations.
        self.tenant = tenant
        self.bindings = dict(bindings)
        self.grants = {email: frozenset(cases) for email, cases in grants.items()}
        self.exchange = exchange
        self.read_case = read_case
        self.read_report = read_report
        self.audit = audit

    def request(self, key, endpoint, op, body):
        if self.bindings.get(key) != endpoint:
            raise HTTPException(403, "unprovisioned endpoint")
        # No endpoint can select the privileged intel or analyst channels.
        operation = {"reputation": "observe", "submissions": "submit", "status": "status"}[op]
        return self.exchange(key, "/v1/" + operation, body)

    def analyst(self, user, case, report_sha):
        email = user["email"]
        allowed = self.grants.get(email, frozenset())
        actor = hashlib.sha256(email.encode()).hexdigest()
        if user.get("tenant_id") != self.tenant or case not in allowed:
            self.audit(actor, "case-denied", "")
            raise HTTPException(403, "case denied")
        try:
            value = self.read_case(case, tenant=self.tenant, allowed_cases=allowed)
            if (value["tenant"], value["case_id"], value["enforcement"]) != (self.tenant, case, "DISABLED"):
                raise ValueError
            if (type(value["evidence"]) is not list or any(
                    e["tenant"] != self.tenant or
                    not re.fullmatch("[a-f0-9]{64}", e["report"]["sha256"]) or
                    e["report"]["sha256"] != e["observed"]["sha256"]
                    for e in value["evidence"])):
                raise ValueError
            if report_sha is not None:
                source = next(e for e in value["evidence"] if e["report"]["report_sha256"] == report_sha)
                if source["tenant"] != self.tenant:
                    raise ValueError
                obs = source["observed"]
                key = [self.tenant, obs["endpoint"], obs["event_id"]]
                sid = hashlib.sha256(json.dumps(key, separators=(",", ":")).encode("ascii")).hexdigest()
                current = self.read_report({"sighting": sid, "report_sha256": report_sha})
                if (current["sighting"] != sid or current["observed"] != obs or current["report"] != source["report"]
                        or type(current["current"]) is not bool):
                    raise ValueError
                value = dict(tenant=self.tenant, case_id=case, report=current["report"],
                             current=current["current"], enforcement="DISABLED")
        except (StopIteration, TypeError, KeyError, ValueError):
            self.audit(actor, "case-denied", case)
            raise HTTPException(403, "evidence unavailable") from None
        self.audit(actor, "report-read" if report_sha else "case-read", case)
        return value
