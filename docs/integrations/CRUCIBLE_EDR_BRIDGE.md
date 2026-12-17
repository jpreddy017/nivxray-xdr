# NivXForge and Crucible static investigation pilot

Draft feature. The routes and incident panel are off by default. No endpoint action, dynamic execution, new incident, automatic verdict or public sandbox connection is implemented. This repository contains the publisher, API boundary, composition interface and incident panel. The private service adapter, transfer approval records, credentials, fixture store and delivery ledger stay outside this repository.

## Integration

A trusted management worker projects a previously persisted file observation under an authenticated endpoint identity. Use Publisher with a fixed administrator-provisioned HTTPS origin and a client TLS context with a private CA and client certificate. Never use an event URL. Only a confirmed miss with explicit gateway permission and a second local policy approval may read the exact approved bytes. Match the original hash and size again. A missing response or ambiguous submission must go to reconciliation using the existing event ID.

All signed operations use POST below `/api/integrations/crucible-edr`. The signature covers exact UTF-8 JSON bytes. See `signing_input` in bridge.py. Reject stale timestamps beyond 300 seconds. Never share a signing key across endpoints or tenants.

| Operation | Signed body |
| --- | --- |
| reputation | schema_version 1.0 as a string, event_id, tenant_id, endpoint_id, observed_at in UTC ending in Z, sha256, size in bytes, event_type file.observed or file.executed, source nivxforge and optional process_guid, ancestry and signer |
| submissions | sighting and base64 content, up to 380 KiB decoded within the existing 512 KiB request limit |
| status | sighting only |

The reputation signature preserves the original v1 framing. The other operations use operation-specific v2 signatures. Use the publisher to construct X-NivX-Key-ID, X-NivX-Timestamp and X-NivX-Signature. Duplicate signed observations within the freshness window are idempotent at the private gateway. That gateway must persist the immutable observation under tenant, endpoint and event ID, reject conflicting reuse, bind every lookup to the authenticated subject and reserve a single job before submission. Do not treat these signatures alone as one-use tokens.

## Controlled setup

1. Provision a private per-tenant gateway with dedicated storage, a scoped static-only service identity, a transfer allowlist and a durable outbox. Connect using mutually authenticated TLS. Require exact report digest, policy, engine and signature epoch validation. A missing or old result cannot authorize a transfer or an endpoint action. Never route endpoint traffic to the execution network.
2. Install `Investigation` on `app.state.crucible_edr` during trusted service initialization. Supply the authenticated key-to-endpoint bindings and injected exchange, read_case, read_report and audit callbacks. Use server-resolved user identities and per-case grants, refreshed on revocation. The case adapter must validate every original sighting, report digest and tenant and commit each unique event only once against an existing case. See runtime.py. No URL-based fallback exists.
3. Set `FORGE_CRUCIBLE_ALLOWED_TENANT` to the dedicated pilot tenant and provision `FORGE_CRUCIBLE_INGEST_KEYS_JSON` from a secret manager. Map unique key IDs to exactly tenant_id, endpoint_id, secret and expires (integer Unix seconds). Generate independent random secrets with at least 32 bytes of entropy. Rotate them independently. Revoke the corresponding gateway grant and certificate on removal. The earlier unscoped key format and reputation URL settings are unsupported.
4. Only in an isolated environment with these bindings, set `FORGE_CRUCIBLE_BRIDGE_ENABLED=true` and restart the API. Absent runtime or credential configuration fails closed. Do not enable against a generic website account or a shared tenant catalogue.
5. The standalone XDR incident Evidence tab uses `VITE_CRUCIBLE_EVIDENCE=true` for the simulated-data build. Its two authenticated GETs read `cases/{case_id}` and `cases/{case_id}/reports/{report_sha256}` under the same prefix. No report link can choose a remote host. A deployment with a tenant selector also needs its native authoritative case resolver via authorize_case. The draft mount rejects identity override headers. The panel only accepts explicitly simulated evidence.

## Test and rollback

From backend, run `python -m pytest -q tests/test_crucible_edr_bridge.py` in an isolated development environment. Verify the full private path before rollout, including expired keys, conflicting replays, unapproved bytes, stale reports, ambiguous submissions, cross-tenant access, redelivery and disabled endpoint actions.

Stop publisher dispatch first. Disable the bridge flag and rebuild the UI with the evidence flag off. Restart the API and restore the preceding release if necessary. Confirm that the routes are unavailable and original case reads still work. Revoke pilot access, pause deliveries and preserve stored evidence, pending reservations, deduplication records and audit history. Reconcile uncertain operations by readback before resuming.
