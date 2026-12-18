// XDR-owned read-only integration boundary. Existing authenticated transport.
// Backend availability and tenant authorization remain required; not runtime isolation.
import api from "@/lib/api";

export async function listEndpoints() {
  const { data } = await api.get("/edr/endpoints");
  return data;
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
