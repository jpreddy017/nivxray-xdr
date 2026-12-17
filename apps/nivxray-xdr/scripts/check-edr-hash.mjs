// Standalone native runner: node --test scripts/check-edr-hash.mjs
// The transport is blocked before import. All authorization labels below are test strings.
import assert from "node:assert/strict";
import { beforeEach, test } from "node:test";

globalThis.fetch = () => { throw new Error("Unexpected network call"); };
const { GET } = await import("../api/edr-hash-evidence.js");
const host = "edr.nivxforge.com";
const origin = "https://" + host;
const route = origin + "/api/edr-hash-evidence";
const tenant = "fixture-customer";
const auth = "Bearer synthetic-test-session";
const hash = "a2ae61fc777126de4f871541cffccc86788b88441e154acaca3bf7e66f401d23";
const start = "2026-12-03T12:34:56.789Z";
const end = "2026-12-17T12:34:56.789Z";
let calls, source;

// backend/services/edr/dashboard.py at 4ffc7afb. Totals precede limit=1.
// A requested digest with zero observations still has a selected_file.
function board(sightings = 3, computers = 2, truncated = false) {
  return {
    ok: true, tenant_id: tenant, range: { start, end, basis: "observed UTC" },
    selected_file: { sha256: hash, sightings, computers, name: "private-name.bin" },
    events_matching: sightings, sightings_in_range: sightings,
    events: sightings ? [{ sha256: hash, path: "/sensitive/path", endpoint_id: "private-device" }] : [],
    scan: { cap: 40000, events_read: truncated ? 40000 : sightings, truncated, ingest_pad_days: 3 },
  };
}

beforeEach(t => {
  process.env.VERCEL_ENV = "production";
  process.env.NIVX_PRODUCT_SCOPE = "edr";
  t.mock.method(Date, "now", () => Date.parse(end));
  calls = [];
  source = () => Response.json(board());
  t.mock.method(globalThis, "fetch", async (url, options) => {
    calls.push({ url, options });
    return source();
  });
});

function request(changes = {}, url = route) {
  const headers = new Headers({
    authorization: auth, "x-tenant-id": tenant, "x-nivx-sha256": hash,
    origin, "sec-fetch-site": "same-origin",
  });
  for (const [name, value] of Object.entries(changes)) {
    if (value === null) headers.delete(name);
    else headers.set(name, value);
  }
  return new Request(url, { headers });
}

async function check(input, status, expected, count) {
  const response = await GET(input);
  assert.equal(calls.length, count);
  assert.equal(response.status, status);
  assert.equal(response.headers.get("cache-control"), "private, no-store, max-age=0");
  assert.equal(response.headers.get("vercel-cdn-cache-control"), "no-store");
  assert.equal(response.headers.get("x-content-type-options"), "nosniff");
  assert.equal(response.headers.get("vary"), "Authorization, X-Tenant-Id, X-NivX-SHA256");
  assert.equal(response.headers.has("set-cookie"), false);
  assert.deepEqual(await response.json(), typeof expected === "string" ? { error: expected } : expected);
}

function projected(sightings, computers, partial) {
  return { schema: "nivxforge.edr.sightings.v1", tenant, sha256: hash, start, end,
    sightings, computers, partial };
}

test("only the fixed EDR board receives approved headers and a bounded 14-day lookup", async () => {
  const input = request({ host, cookie: "fixture=do-not-forward", "x-forwarded-host": "forged.invalid",
    "x-forwarded-for": "192.0.2.1", "x-principal-id": "spoof", "x-user-id": "spoof",
    "x-nivx-key-id": "spoof", "x-callback-url": "https://untrusted.invalid/" });
  await check(input, 200, projected(3, 2, false), 1);
  const { url, options } = calls[0];
  const dest = new URL(url);
  assert.equal(dest.origin + dest.pathname, "https://nivxray.nivxforge.com/api/edr/dashboard/board");
  assert.deepEqual([...dest.searchParams], [["sha256", hash], ["start", start], ["end", end], ["limit", "1"]]);
  assert.equal(dest.username + dest.password + dest.hash, "");
  assert.deepEqual(Object.fromEntries(new Headers(options.headers)),
    { authorization: auth, "x-tenant-id": tenant, accept: "application/json" });
  assert.equal(options.method ?? "GET", "GET");
  assert.equal(options.body, undefined);
  assert.equal(options.redirect, "error");
  assert.equal(options.cache, "no-store");
  assert.ok(options.signal instanceof AbortSignal);
});

for (const [name, n, devices, partial] of [
  ["zero", 0, 0, false], ["partial zero", 0, 0, true],
  ["partial count", 7, 4, true], ["missing endpoint identity", 1, 0, false],
  ["exactly at cap", 40000, 4, false],
]) {
  test(name + " preserves the scan boundary and reveals no raw event data", async () => {
    source = () => Response.json(board(n, devices, partial));
    await check(request(), 200, projected(n, devices, partial), 1);
  });
}

for (const [env, scope] of [["preview", "edr"], ["development", "edr"], ["production", "xdr"],
                             ["production", ""], ["", "edr"]]) {
  test("disabled outside the production EDR scope " + JSON.stringify([env, scope]), async () => {
    process.env.VERCEL_ENV = env;
    process.env.NIVX_PRODUCT_SCOPE = scope;
    await check(request(), 404, "EDR_ONLY", 0);
  });
}

for (const [name, changes, url] of [
  ["preview alias", {}, "https://preview.example.invalid/api/edr-hash-evidence"],
  ["spoofed Host", { host }, "https://untrusted.invalid/api/edr-hash-evidence"],
  ["plain HTTP", { host }, "http://" + host + "/api/edr-hash-evidence"],
  ["nonstandard origin port", { host }, origin + ":444/api/edr-hash-evidence"],
  ["wrong host", { host: "xdr.nivxforge.com" }],
  ["empty explicit host", { host: "" }],
  ["host suffix", { host: host + ".example.invalid" }],
  ["hostname with port", { host: host + ":8080" }],
]) {
  test("rejects " + name, () => check(request(changes, url), 404, "EDR_ONLY", 0));
}

for (const [name, changes] of [
  ["missing session", { authorization: null }], ["cookie alone", { authorization: null, cookie: "test=session" }],
  ["short bearer", { authorization: "Bearer tiny" }], ["incorrect scheme", { authorization: "Basic example-test-string" }],
  ["oversized bearer", { authorization: "Bearer " + "a".repeat(8193) }],
]) {
  test(name, () => check(request(changes), 401, "SESSION_REQUIRED", 0));
}

for (const [name, changes] of [
  ["missing tenant", { "x-tenant-id": null }], ["default", { "x-tenant-id": "default" }],
  ["mixed case default", { "x-tenant-id": "DeFaUlT" }], ["tenant escape", { "x-tenant-id": "../another" }],
  ["tenant list", { "x-tenant-id": "one,two" }], ["oversized tenant", { "x-tenant-id": "a".repeat(81) }],
  ["untrusted origin", { origin: "https://untrusted.invalid" }], ["opaque origin", { origin: "null" }],
  ["cross-site request", { "sec-fetch-site": "cross-site" }], ["sibling site", { "sec-fetch-site": "same-site" }],
]) {
  test(name, () => check(request(changes), 403, "CUSTOMER_REQUIRED", 0));
}

for (const [header, status, code] of [
  ["authorization", 401, "SESSION_REQUIRED"], ["x-tenant-id", 403, "CUSTOMER_REQUIRED"],
  ["x-nivx-sha256", 400, "INVALID_LOOKUP"],
]) {
  test("rejects ambiguous " + header, async () => {
    const input = request();
    input.headers.append(header, input.headers.get(header));
    await check(input, status, code, 0);
  });
}

for (const [name, digest] of [
  ["absent", null], ["uppercase", hash.toUpperCase()], ["short", hash.slice(1)], ["overlong", hash + "a"],
  ["non-hex", "g".repeat(64)], ["query injection", hash + "&limit=500"], ["non-ASCII", "é".repeat(64)],
]) {
  test("rejects " + name + " digest", () => check(request({ "x-nivx-sha256": digest }), 400, "INVALID_LOOKUP", 0));
}

test("forbids query parameters even with valid credentials", () =>
  check(request({}, route + "?sha256=" + hash), 400, "INVALID_LOOKUP", 0));
test("forbids a body", () =>
  check(new Request(route, { method: "POST", headers: request().headers, body: "text" }), 400, "INVALID_LOOKUP", 0));

for (const [key, bad] of [
  ["ok", false], ["tenant_id", "other"], ["range.start", end], ["range.end", start],
  ["range.basis", "ingested"], ["selected_file.sha256", "0".repeat(64)], ["selected_file", null],
  ["selected_file.sightings", "3"], ["selected_file.sightings", -1], ["selected_file.computers", 4],
  ["selected_file.computers", 1.5], ["selected_file.computers", false], ["events_matching", 2],
  ["scan.events_read", 2], ["scan.events_read", Number.MAX_SAFE_INTEGER + 1],
  ["scan.cap", 50000], ["scan.cap", "40000"], ["scan.events_read", 40001],
  ["scan.truncated", true], ["scan.truncated", 1], ["scan", null],
]) {
  test("rejects inconsistent board " + key + "=" + JSON.stringify(bad), async () => {
    const doc = board();
    const [section, field] = key.split(".");
    if (field) doc[section][field] = bad;
    else doc[section] = bad;
    source = () => Response.json(doc);
    await check(request(), 502, "UNVERIFIED_SOURCE", 1);
  });
}

for (const [upstream, status, code] of [
  [401, 401, "ACCESS_DENIED"], [403, 403, "ACCESS_DENIED"], [429, 429, "TRY_LATER"],
  [302, 503, "SOURCE_UNAVAILABLE"], [404, 503, "SOURCE_UNAVAILABLE"], [500, 503, "SOURCE_UNAVAILABLE"],
]) {
  test("maps HTTP " + upstream + " without reflecting upstream details", async () => {
    source = () => Response.json({ private: "upstream detail" }, { status: upstream,
      headers: { "set-cookie": "private-cookie", location: "https://untrusted.invalid/" } });
    await check(request(), status, code, 1);
  });
}

const jsonHeaders = { headers: { "content-type": "application/json; charset=utf-8" } };
for (const [name, response] of [
  ["transport failure", () => { throw new Error("sensitive connection detail"); }],
  ["timeout", () => { throw new DOMException("private detail", "TimeoutError"); }],
  ["HTML", () => new Response("<html/>", { headers: { "content-type": "text/html" } })],
  ["invalid JSON", () => new Response("{", jsonHeaders)],
  ["invalid UTF-8", () => new Response(new Uint8Array([0xff]), jsonHeaders)],
  ["oversized valid JSON", () => Response.json({ ...board(), pad: "a".repeat(128 * 1024) })],
  ["missing body", () => new Response(null, jsonHeaders)],
]) {
  test(name + " cannot become zero sightings", async () => {
    source = response;
    await check(request(), 503, "SOURCE_UNAVAILABLE", 1);
  });
}
