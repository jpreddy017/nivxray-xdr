import React, { createContext, useContext, useEffect, useState } from "react";
import { RefreshCw } from "lucide-react";
import { getComputer } from "@/nivxforge/onboardingApi";
import "./delivery-review.css";

const actions = {
  DELIVERY_CEASED: ["Delivery stopped", "Check device power, sensor service and outbound connectivity. Confirm a new event after recovery."],
  DELIVERY_BACKLOGGED_AT_SENSOR: ["Events queued", "Check the local queue and upload errors. Compare queue depth on the next check."],
  LINK_ALIVE_NO_NEW_EVIDENCE: ["Heartbeat only", "The link is active. Check collection settings and recent activity before concluding the device was idle."],
  NEVER_DELIVERED: ["No deliveries recorded", "Check enrollment and verify the first authenticated event before relying on this device."],
  CREDENTIAL_REVOKED: ["Credential revoked", "Delivery is disabled. Confirm retirement or arrange authorized re-enrollment."],
  DELIVERY_WITHIN_DECLARED_CADENCE: ["Within cadence at last check", "Events arrived within the expected interval. Live Query support and prevention are separate checks."],
};

export const DeviceReading = createContext(undefined);

const statusBasis = {
  REVOKED: "CREDENTIAL_REVOKED",
  SILENT: "DELIVERY_CEASED",
  CONNECTED: "DELIVERY_WITHIN_DECLARED_CADENCE",
  ENROLLED_NO_TELEMETRY: "NEVER_DELIVERED",
  ALIVE_NO_RECENT_TELEMETRY: "LINK_ALIVE_NO_NEW_EVIDENCE",
};

function dateMs(value) {
  return typeof value === "string" && /(?:Z|[+-]\d\d:\d\d)$/.test(value) ? Date.parse(value) : NaN;
}

function utc(value) {
  return Number.isFinite(dateMs(value)) ? new Date(value).toISOString().slice(0, 19).replace("T", " ") + " UTC" : "Unreported";
}

const count = value => Number.isSafeInteger(value) && value >= 0 ? value.toLocaleString() : "Unreported";

// Match the exact response identity. Reuse the record fetched for the
// fleet or device header, without aggregating the observation store.
export function deliverySnapshot(data, tenant, endpoint) {
  const row = data?.computer;
  if (!tenant || !endpoint || data?.tenant_id !== tenant || row?.endpoint_id !== endpoint ||
      (row.tenant_id != null && row.tenant_id !== tenant) || !Object.hasOwn(statusBasis, row.status) ||
      !Number.isFinite(dateMs(data.readAt))) return null;

  const t = row.telemetry || {};
  const last = t.last_telemetry_at;
  const beat = t.last_heartbeat_at;
  const queued = t.queue_depth_at_sensor;
  const status = row.status;
  const active = status === "ALIVE_NO_RECENT_TELEMETRY";
  if ((row.credential_state === "REVOKED" && status !== "REVOKED") ||
      (last != null && !Number.isFinite(dateMs(last))) ||
      (beat != null && !Number.isFinite(dateMs(beat))) ||
      (status === "ENROLLED_NO_TELEMETRY" && last != null) ||
      (status !== "REVOKED" && status !== "ENROLLED_NO_TELEMETRY" && last == null) ||
      (active && !beat)) return null;

  const basis = active && Number.isSafeInteger(queued) && queued > 0
    ? "DELIVERY_BACKLOGGED_AT_SENSOR" : statusBasis[status];
  const [label, action] = actions[basis];
  const cadence = t.report_interval_seconds;
  const backlog = status === "SILENT" && Number.isSafeInteger(queued) && queued > 0;
  return { at: utc(data.readAt), label, action, state: status, backlog,
    cadence: Number.isFinite(cadence) && cadence > 0 ? cadence + " s" : "Unreported",
    heartbeat: utc(beat), delivered: utc(last), queued: count(queued) };
}

function Snapshot({ tenant, endpoint, initial }) {
  const [revision, setRevision] = useState(0);
  const [reading, setReading] = useState(() => initial === undefined ? { pending: true }
    : { snapshot: deliverySnapshot(initial, tenant, endpoint), pending: false });
  const needsRead = initial === undefined || revision > 0;
  useEffect(() => {
    if (!needsRead) return;
    const ac = new AbortController();
    const finish = snapshot => {
      if (!ac.signal.aborted) setReading({ snapshot, pending: false });
    };
    async function load() {
      try {
        const d = await getComputer(endpoint, 24, { signal: ac.signal, timeout: 12000 });
        finish(deliverySnapshot({ ...d, readAt: new Date().toISOString() }, tenant, endpoint));
      } catch { finish(null); }
    }
    load();
    return () => ac.abort();
  }, [tenant, endpoint, revision, needsRead]);

  const { pending, snapshot: s } = reading;
  return (
    <section className="nv-delivery" aria-label="Sensor delivery" data-testid="sensor-delivery"
             data-state={s?.state || (pending ? "CHECKING" : "UNKNOWN")}>
      <div className="nv-delivery-line">
        <strong>Sensor delivery</strong>
        <span role="status" className="nv-delivery-state">
          {pending ? "Checking…" : s ? s.label : "Unverified"}
        </span>
        {s && <span>Last telemetry · {s.delivered}</span>}
        <button type="button" disabled={pending} aria-label="Refresh sensor delivery"
                onClick={() => { setReading({ pending: true }); setRevision(n => n + 1); }}>
          <RefreshCw size={13} aria-hidden="true" /> Refresh
        </button>
      </div>
      {s ? <>
        <p>{s.action}</p>
        {s.backlog && <p><strong>Last reported queue · {s.queued}</strong> events.
          {" "}Current depth unknown. Preserve the local queue until delivery is reconciled.</p>}
        <details>
          <summary>Delivery details · read {s.at}</summary>
          <dl>
            {[["Last heartbeat", s.heartbeat], ["Last reported queue", s.queued],
              ["Report interval", s.cadence]].map(([key, value]) =>
                <div key={key}><dt>{key}</dt><dd>{value}</dd></div>)}
          </dl>
        </details>
      </> : !pending && <p>Could not verify this device’s delivery. Historical events cannot confirm current coverage.</p>}
    </section>
  );
}

export default function DeliveryReview({ tenant, endpoint, reading }) {
  const inherited = useContext(DeviceReading);
  if (!tenant || !endpoint || endpoint === "__listed__") return null;
  const initial = reading === undefined ? inherited : reading;
  return <Snapshot key={JSON.stringify([tenant, endpoint, initial?.readAt])}
                   tenant={tenant} endpoint={endpoint} initial={initial} />;
}
