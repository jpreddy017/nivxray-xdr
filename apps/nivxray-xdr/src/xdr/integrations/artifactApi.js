// XDR-owned read-only integration boundary. Existing authenticated transport.
// Backend availability and tenant authorization remain required; not runtime isolation.
import api from "@/lib/api";

export async function getDecodedArtifact(sha256) {
  // 404 ("no record for this digest") is a legitimate evidence answer, not
  // a transport failure, so it is not raised as an exception.
  const res = await api.get(
    `/v2/decoded-artifacts/${encodeURIComponent(sha256)}`,
    { validateStatus: (s) => s === 200 || s === 404 });
  return { status: res.status, data: res.data };
}
export async function getDecodedArtifactStats() {
  const { data } = await api.get("/v2/decoded-artifacts/stats/summary");
  return data;
}
