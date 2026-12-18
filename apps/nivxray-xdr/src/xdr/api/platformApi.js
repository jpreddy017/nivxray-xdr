// XDR-owned session and response reads. Preserve server authorization and error propagation.
import api from "@/lib/api";
export async function getSessionContext() {
  const { data } = await api.get("/xdr/rbac/session-context");
  return data?.data || null;
}
export async function getPendingApprovals() {
  const { data } = await api.get("/xdr/respond/pending-approvals");
  return data;
}
export async function getResponseEngineHealth() {
  const { data } = await api.get("/xdr/respond/health");
  return data;
}
