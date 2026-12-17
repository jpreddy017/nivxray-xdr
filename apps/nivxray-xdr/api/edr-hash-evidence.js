// EDR production only. No sample bytes, user-selected destinations, storage or actions.
// Authority remains with the platform's authenticated edr_tenant + edr_scope resolver.
const DAY = 86400000;
const headers = {
  "Cache-Control": "private, no-store, max-age=0",
  "Vercel-CDN-Cache-Control": "no-store",
  "X-Content-Type-Options": "nosniff",
  "Vary": "Authorization, X-Tenant-Id, X-NivX-SHA256",
};
const answer = (status, value) => Response.json(value, {status, headers});
const failure = (status, code) => answer(status, {error: code});
const count = n => Number.isSafeInteger(n) && n >= 0;

async function readBoard(response) {
  if (!/^application\/json(?:\s*;|$)/i.test(response.headers.get("content-type") || ""))
    throw new Error("unexpected format");
  const reader = response.body.getReader();
  const bytes = new Uint8Array(128 * 1024);
  let used = 0;
  try {
    while (true) {
      const {done, value} = await reader.read();
      if (done) break;
      if (value.length > bytes.length - used) throw new Error("oversized response");
      bytes.set(value, used);
      used += value.length;
    }
  } finally { await reader.cancel(); }
  return JSON.parse(new TextDecoder("utf-8",{fatal:true}).decode(bytes.subarray(0, used)));
}

export async function GET(request) {
  const host = "edr.nivxforge.com";
  const h = request.headers;
  const url = new URL(request.url);
  if (process.env.VERCEL_ENV !== "production" || process.env.NIVX_PRODUCT_SCOPE !== "edr" ||
      url.origin !== "https://" + host || (h.has("host") && h.get("host") !== host))
    return failure(404, "EDR_ONLY");
  const auth = h.get("authorization") || "";
  if (!/^Bearer [A-Za-z0-9._~-]{12,8192}$/i.test(auth)) return failure(401, "SESSION_REQUIRED");
  const tenant = h.get("x-tenant-id") || "";
  if (!/^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,79}$/.test(tenant) || tenant.toLowerCase() === "default" ||
      (h.has("origin") && h.get("origin") !== "https://" + host) ||
      (h.has("sec-fetch-site") && h.get("sec-fetch-site") !== "same-origin"))
    return failure(403, "CUSTOMER_REQUIRED");
  const hash = h.get("x-nivx-sha256") || "";
  if (!/^[a-f0-9]{64}$/.test(hash) || url.search || request.body)
    return failure(400, "INVALID_LOOKUP");
  const now = Date.now();
  const start = new Date(now - 14 * DAY).toISOString(), end = new Date(now).toISOString();
  const query = new URLSearchParams({sha256:hash, start, end, limit:"1"});
  try {
    const response = await fetch("https://nivxray.nivxforge.com/api/edr/dashboard/board?" + query, {
      headers: {Authorization:auth, "X-Tenant-Id":tenant, Accept:"application/json"},
      redirect:"error", cache:"no-store", signal:AbortSignal.timeout(8000),
    });
    if (response.status === 401 || response.status === 403) return failure(response.status, "ACCESS_DENIED");
    if (response.status === 429) return failure(429, "TRY_LATER");
    if (response.status !== 200) return failure(503, "SOURCE_UNAVAILABLE");
    const board = await readBoard(response);
    const item = board?.selected_file;
    if (board?.ok !== true || board.tenant_id !== tenant || board.range?.start !== start ||
        board.range?.end !== end || board.range?.basis !== "observed UTC" ||
        item?.sha256 !== hash || !count(item.sightings) || !count(item.computers) ||
        item.computers > item.sightings || board.events_matching !== item.sightings ||
        !count(board.scan?.events_read) || board.scan.events_read < item.sightings ||
        board.scan.cap !== 40000 || board.scan.events_read > board.scan.cap ||
        typeof board.scan.truncated !== "boolean" ||
        (board.scan.truncated && board.scan.events_read !== board.scan.cap))
      return failure(502,"UNVERIFIED_SOURCE");
    return answer(200, {schema:"nivxforge.edr.sightings.v1", tenant, sha256:hash,
      start, end, sightings:item.sightings, computers:item.computers,
      partial:board.scan.truncated});
  } catch { return failure(503, "SOURCE_UNAVAILABLE"); }
}
