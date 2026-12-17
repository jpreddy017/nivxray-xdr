# NivXForge EDR ↔ Crucible: I1 guarded bridge

## Delivery and limitations

The new integration accepts signed EDR **file metadata** and performs a hash-first lookup against an explicitly configured Crucible HTTPS endpoint. It is OFF by default. The actual Crucible API path and response schema have not yet been verified, so no live interoperability is claimed.

The new route, when enabled, is POST /api/integrations/crucible-edr/reputation. It accepts schema_version=1.0, event_id, tenant_id, endpoint_id, observed_at (timezone required), sha256, event_type (file.observed/file.executed), source, and optional filename/process_guid.

## Configuration (all FORGE_ namespaced)

- FORGE_CRUCIBLE_BRIDGE_ENABLED=true (otherwise disabled)
- FORGE_CRUCIBLE_INGEST_KEYS_JSON: server-side mapping of key IDs to tenant_id and random secret (at least 32 characters). Keep in secrets manager.
- FORGE_CRUCIBLE_ALLOWED_TENANT: one explicitly authorized pilot tenant; single-tenant only.
- FORGE_CRUCIBLE_REPUTATION_URL: exact authorized HTTPS reputation endpoint, not provided by event.
- FORGE_CRUCIBLE_REPUTATION_TOKEN: scoped service token, stored securely.

## Signed event

Caller sends X-NivX-Key-ID, X-NivX-Timestamp (UTC epoch seconds), and X-NivX-Signature = sha256=HMAC_HEX.

HMAC-SHA256 message: ASCII v1 + newline + ASCII timestamp + newline + raw JSON body. Tenant identity is taken ONLY from the signing key mapping and checked against the JSON tenant_id; X-Tenant-Id request headers are not trusted.

The bridge rejects invalid signatures, stale timestamps (>300 seconds), unrecognized tenants, unexpected fields, bad SHA-256 hashes and non-HTTPS destinations. Request bodies are capped at 16 KiB. A reverse proxy must also apply rate and body-size limits.

Important: A 5-minute timestamp alone is NOT durable replay prevention. Add a persistent nonce/event-id store and idempotent delivery before any production use.

## Safety boundaries

The bridge never uploads bytes, executes files, creates XDR incidents, changes the current NivXForge read-only preview router, or performs endpoint kill/isolation/quarantine. No guest-network connectivity is introduced. Lookup errors, hash mismatch and missing fields cannot produce a trusted benign verdict. Downstream verdicts are explicitly unvalidated and must not authorize enforcement.

The existing main Crucible site is NOT modified or connected by this PR.

## Required next steps

1. Inspect the actual Crucible API and agree exact schema, authentication and tenant scope.
2. Review the integration trust-boundary ADR before enabling the new route.
3. Add durable replay/idempotency, audit logs, tenant-scoped tokens and validated report provenance.
4. Add approved sample upload, static-analysis job tracking and NivXRay incident correlation.
5. Test a harmless real EDR event end-to-end in audit-only mode.
6. Keep autonomous endpoint response disabled until separately validated.

## Tests

PYTHONPATH=backend python -m pytest -q backend/tests/test_crucible_edr_bridge.py

Unit checks verify signing, tenant isolation, fail-closed behavior and no response actions. Offline tests cannot prove live Crucible operation.
