import React, { useEffect, useState } from "react";
import { RefreshCw } from "lucide-react";
import { getTelemetryFreshness } from "@/nivxforge/edrApi";
import "./delivery-review.css";

const actions = {
  DELIVERY_CEASED: ["Delivery stopped", "Check device power, sensor service and outbound connectivity. Confirm a new event after recovery."],
  DELIVERY_LATE_LINK_UNCONFIRMED: ["Delivery late", "Check connectivity and service health. A recent heartbeat could not be confirmed."],
  DELIVERY_BACKLOGGED_AT_SENSOR: ["Events queued", "Check the local queue and upload errors. Compare queue depth on the next check."],
  LINK_ALIVE_NO_NEW_EVIDENCE: ["Heartbeat only", "The link is active. Check collection settings and recent activity before concluding the device was idle."],
  NEVER_DELIVERED: ["No deliveries recorded", "Check enrollment and verify the first authenticated event before relying on this device."],
  CREDENTIAL_REVOKED: ["Credential revoked", "Delivery is disabled. Confirm retirement or arrange authorized re-enrollment."],
  DELIVERY_WITHIN_DECLARED_CADENCE: ["Within cadence", "Events arrived within the expected interval. Live Query support and prevention are separate checks."],
};

const states = {
  BLIND_NO_DELIVERY: ["DELIVERY_CEASED", "NEVER_DELIVERED", "CREDENTIAL_REVOKED", "DELIVERY_BACKLOGGED_AT_SENSOR", "LINK_ALIVE_NO_NEW_EVIDENCE"],
  STALE: ["DELIVERY_LATE_LINK_UNCONFIRMED", "DELIVERY_BACKLOGGED_AT_SENSOR", "LINK_ALIVE_NO_NEW_EVIDENCE"],
  DELIVERING: ["DELIVERY_WITHIN_DECLARED_CADENCE"],
};

function dateMs(value) {
  return typeof value === "string" && /(?:Z|[+-]\d\d:\d\d)$/.test(value) ? Date.parse(value) : NaN;
}

function utc(value) {
  return Number.isFinite(dateMs(value)) ? new Date(value).toISOString().slice(0, 19).replace("T", " ") + " UTC" : "Unreported";
}

const count = value => Number.isSafeInteger(value) && value >= 0 ? value.toLocaleString() : "Unreported";

// The server can return a fleet summary on an unresolved device. A fleet
// statement, hostname match or adjacent row must never stand in for the target.
export function deliverySnapshot(data, tenant, endpoint) {
  const row = data?.endpoints?.[0];
  const d = row?.delivery;
  const at = data?.fleet?.evaluated_at;
  const evaluated = dateMs(at);
  if (!tenant || !endpoint || data?.state === "ENDPOINT_NOT_RESOLVED" ||
      data?.fleet?.scope !== "CALLER_AUTHORISED_FLEET" || !Number.isFinite(evaluated) ||
      !Array.isArray(data?.endpoints) || data.endpoints.length !== 1 || data.count !== 1 ||
      row?.tenant_id !== tenant || row.endpoint_id !== endpoint ||
      !d || !Object.hasOwn(states, d.state) || !states[d.state].includes(d.basis)) return null;

  const delivered = dateMs(d.last_delivery_at);
  const heartbeat = dateMs(d.last_heartbeat_at);
  if ((d.last_delivery_at != null && (!Number.isFinite(delivered) || delivered > evaluated)) ||
      (d.last_heartbeat_at != null && (!Number.isFinite(heartbeat) || heartbeat > evaluated)) ||
      (d.basis === "NEVER_DELIVERED" && d.last_delivery_at != null) ||
      (d.basis !== "CREDENTIAL_REVOKED" && d.basis !== "NEVER_DELIVERED" && !Number.isFinite(delivered)) ||
      (["DELIVERY_BACKLOGGED_AT_SENSOR", "LINK_ALIVE_NO_NEW_EVIDENCE"].includes(d.basis) &&
        (!Number.isFinite(heartbeat) || d.link_confirmed !== true)) ||
      (d.basis === "DELIVERY_BACKLOGGED_AT_SENSOR" && !(Number.isSafeInteger(d.queue_depth) && d.queue_depth > 0))) return null;

  const canonical = row.investigability?.state;
  const evidence = canonical === "INVESTIGABLE" ? "Indexed events available"
    : canonical === "NO_DELIVERY_TO_ASSESS" ? "No delivery to assess" : "Indexed evidence unconfirmed";
  const cadence = d.thresholds?.report_interval_s;
  const [label, action] = actions[d.basis];
  return { at: utc(at), label, action, evidence, state: d.state,
    cadence: Number.isFinite(cadence) && cadence > 0 ? cadence + " s" : "Unreported",
    heartbeat: utc(d.last_heartbeat_at), delivered: utc(d.last_delivery_at), queued: count(d.queue_depth) };
}

function Snapshot({ tenant, endpoint }) {
  const [revision, setRevision] = useState(0);
  const [reading, setReading] = useState({ pending: true });
  useEffect(() => {
    const ac = new AbortController();
    const finish = snapshot => {
      if (!ac.signal.aborted) setReading({ snapshot, pending: false });
    };
    // Single, bounded read on selection. A health check never queues an
    // endpoint command, and does not join the trajectory refresh loop.
    async function load() {
      try {
        const data = await getTelemetryFreshness(endpoint, { signal: ac.signal, timeout: 12000 });
        finish(deliverySnapshot(data, tenant, endpoint));
      } catch { finish(null); }
    }
    load();
    return () => ac.abort();
  }, [tenant, endpoint, revision]);

  const { pending, snapshot: s } = reading;
  return (
    <section className="nv-delivery" aria-label="Sensor delivery" data-testid="sensor-delivery"
             data-state={s?.state || (pending ? "CHECKING" : "UNKNOWN")}>
      <div className="nv-delivery-line">
        <strong>Sensor delivery</strong>
        <span role="status" className="nv-delivery-state">
          {pending ? "Checking…" : s ? s.label : "Unverified"}
        </span>
        {s && <span>Last event received · {s.delivered}</span>}
        <button type="button" disabled={pending} aria-label="Refresh sensor delivery"
                onClick={() => { setReading({ pending: true }); setRevision(n => n + 1); }}>
          <RefreshCw size={13} aria-hidden="true" /> Refresh
        </button>
      </div>
      {s ? <>
        <p>{s.action}</p>
        <details>
          <summary>Delivery details · checked {s.at}</summary>
          <dl>
            {[["Last heartbeat", s.heartbeat], ["Events queued", s.queued],
              ["Report interval", s.cadence], ["Investigation", s.evidence]].map(([key, value]) =>
                <div key={key}><dt>{key}</dt><dd>{value}</dd></div>)}
          </dl>
        </details>
      </> : !pending && <p>Could not verify this device’s delivery. Historical events cannot confirm current coverage.</p>}
    </section>
  );
}

export default function DeliveryReview({ tenant, endpoint }) {
  if (!tenant || !endpoint || endpoint === "__listed__") return null;
  return <Snapshot key={JSON.stringify([tenant, endpoint])} tenant={tenant} endpoint={endpoint} />;
}
