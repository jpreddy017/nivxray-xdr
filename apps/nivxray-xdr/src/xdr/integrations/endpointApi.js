// XDR-owned read-only integration boundary. Existing authenticated transport.
// Backend availability and tenant authorization remain required; not runtime isolation.
import api from "@/lib/api";
import { TENANT_HEADER } from "@/lib/tenant";

export async function listEndpoints({ signal, tenant } = {}) {
  const { data } = await api.get("/edr/endpoints", {
    signal, ...(tenant && { headers: { [TENANT_HEADER]: tenant } }),
  });
  return data;
}

// Distinct read model. Never convert an enrollment into an observation.
export async function enrolledComputers(tenant, signal) {
  if (!tenant || signal?.aborted) throw Error("Missing enrollment scope");
  const { data } = await api.get("/edr/onboarding/computers", {
    signal, timeout: 6500, headers: { [TENANT_HEADER]: tenant },
    params: { detection_window_hours: 24 },
  });
  if (data?.tenant_id !== tenant || !Array.isArray(data.computers) ||
      data.count !== data.computers.length) throw Error("Unverified enrollment scope");
  const seen = new Set();
  const text = value => typeof value === "string" && value.trim() ? value : null;
  return data.computers.map((row) => {
    const id = row?.endpoint_id;
    if (typeof id !== "string" || !id.trim() || seen.has(id) ||
        ("tenant_id" in row && row.tenant_id !== tenant) ||
        ("tenant" in row && row.tenant !== tenant)) {
      throw Error("Invalid enrollment");
    }
    seen.add(id);
    return { endpoint_id: id, hostname: text(row.hostname), os: text(row.os),
      enrollment_state: text(row.enrollment_state), last_seen: text(row.last_seen) };
  });
}
export async function getDeviceTrajectory(device, hours = 24) {
  const params = hours === 0
    ? { device, all_time: true }
    : { device, hours };
  const { data } = await api.get("/edr/device-trajectory", { params });
  return data;
}
export async function getFileTrajectory(key, keyType = "name") {
  const { data } = await api.get("/edr/file-trajectory",
                                 { params: { key, key_type: keyType } });
  return data;
}
export async function getFleetSpreadIndex() {
  const { data } = await api.get("/edr/fleet-spread-index");
  return data;
}
export async function getObservationNarrative(device, eventIid) {
  const { data } = await api.get("/edr/observation-narrative",
                                 { params: { device, event_iid: eventIid }});
  return data;
}
