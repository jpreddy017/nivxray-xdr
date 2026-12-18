/**
 * NivXForge EDR · Live Query.
 *
 * Version one asks one read-only question — which running processes match this
 * exact name on this computer, now — and every answer carries the question and
 * the target beside it, so an analyst can see exactly what was checked.
 *
 * A query id is a response-plane command id, so the id shown on a selected
 * computer is the id in Dashboard history: one record, two doors.
 */
import { Loader2, RefreshCw, Terminal } from "lucide-react";
import React, { useCallback, useEffect, useRef, useState } from "react";
import { useSearchParams } from "react-router-dom";

import { useActingCustomer, readActingCustomer, CUSTOMER_READY } from "@/lib/actingCustomer";
import NivXForgeConsole from "@/nivxforge/NivXForgeConsole";
import { listQueries, liveQuery, queryResult } from "@/nivxforge/edrApi";
import DeliveryReview from "@/nivxforge/components/DeliveryReview";
import { ControlReference } from "@/components/ControlReference";

const utc = (iso, len = 19) => {
  if (!iso) return "—";
  try { return new Date(iso).toISOString().replace("T", " ").slice(0, len) + "Z"; }
  catch { return String(iso); }
};

const TONE = {
  COMPLETED_WITH_MATCHES: "var(--mint, #3fae7d)",
  COMPLETED_NO_MATCHES: "var(--cyan, #39b7c4)",
  QUEUED: "var(--muted, #8a9199)",
  RUNNING: "var(--cyan, #39b7c4)",
  FAILED: "var(--red, #d05353)",
  CAPABILITY_UNAVAILABLE: "var(--amber, #d08700)",
  TIMED_OUT: "var(--amber, #d08700)",
};

const LABEL = {
  COMPLETED_WITH_MATCHES: "Answered · matches",
  COMPLETED_NO_MATCHES: "Answered · no matches",
  QUEUED: "Queued",
  RUNNING: "Running",
  FAILED: "Failed",
  CAPABILITY_UNAVAILABLE: "Capability unavailable",
  TIMED_OUT: "Timed out",
};

const Status = ({ status, testid = "lq-status" }) => (
  <span data-testid={testid} data-status={status}
        style={{ color: TONE[status] || "inherit", fontSize: 11.5,
                 letterSpacing: ".04em", textTransform: "uppercase" }}>
    {LABEL[status] || status}
  </span>
);


function validateQuery(data, tenant, device, queryId) {
  if (data?.tenant_id !== tenant || typeof data.query_id !== "string" || !data.query_id ||
      !data.endpoint_id || (device && data.endpoint_id !== device) ||
      (queryId && data.query_id !== queryId) || !Object.hasOwn(LABEL, data.status)) {
    throw new Error("Query identity or status could not be verified.");
  }
  return data;
}

function message(e) {
  const d = e?.response?.data?.detail;
  return d?.reason || d?.error || e?.message || "Query unavailable.";
}

export default function EdrLiveQueryPage() {
  return <NivXForgeConsole activeTab="live-query"><QueryScope /></NivXForgeConsole>;
}

function QueryScope() {
  const customer = useActingCustomer();
  const [params] = useSearchParams();
  const device = params.get("device")?.trim() || "";
  if (customer.state !== CUSTOMER_READY || !customer.tenant) {
    return <p role="status">Select an authorized customer to read query history.</p>;
  }
  const target = device === "__listed__" ? "" : device;
  return <QueryView key={JSON.stringify([customer.tenant, target, params.get("query")])}
                    tenant={customer.tenant} device={target} />;
}

function QueryView({ tenant, device }) {
  const [params, setParams] = useSearchParams();
  const openQuery = params.get("query") || "";
  const [name, setName] = useState(params.get("name") || "");
  const [list, setList] = useState(null);
  const [q, setQ] = useState(null);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState(null);
  const [historyError, setHistoryError] = useState(null);
  const [revision, setRevision] = useState(0);
  const [detailRevision, setDetailRevision] = useState(0);
  const refresh = useCallback(() => setRevision(r => r + 1), []);
  const alive = useRef(false);
  const posting = useRef(false);
  const current = useCallback(() => alive.current && readActingCustomer().tenant === tenant, [tenant]);
  useEffect(() => {
    alive.current = true;
    return () => { alive.current = false; };
  }, []);

  useEffect(() => {
    if (!current()) return;
    let live = true;
    setHistoryError(null);
    listQueries(device || undefined)
      .then(d => {
        if (!live || !current()) return;
        if (d?.tenant_id !== tenant || d.ok !== true || !Array.isArray(d.queries) ||
            (d.endpoint_id && d.endpoint_id !== device)) throw Error("Query history could not be verified.");
        for (const row of d.queries) validateQuery(row, tenant, device);
        setList(d);
      })
      .catch(e => {
        if (live && current()) { setList(null); setHistoryError(message(e)); }
      });
    return () => { live = false; };
  }, [device, tenant, current, revision]);

  useEffect(() => {
    if (!openQuery || !current()) return;
    let live = true, timer;
    const tick = async () => {
      try {
        const d = await queryResult(openQuery);
        if (!live || !current()) return;
        validateQuery(d, tenant, device, openQuery);
        if (!Array.isArray(d.rows) ||
            (d.status === "COMPLETED_WITH_MATCHES" && !d.rows.length) ||
            (d.status === "COMPLETED_NO_MATCHES" && (d.rows.length || d.match_count !== 0))) {
          throw Error("The returned process evidence is inconsistent.");
        }
        if (d.sensor_version === "win-read-1" && d.status.startsWith("COMPLETED") &&
            (d.command_state !== "EXECUTED" || d.match_count !== d.rows.length ||
             !Number.isInteger(d.processes_examined) || d.processes_examined < Math.max(1,d.rows.length) ||
             !Number.isFinite(Date.parse(d.collected_at)) || !/^winlogon\.exe$/i.test(d.process_name) ||
             d.rows.some(r => !Number.isInteger(r?.pid) || r.pid < 1 || !/^winlogon\.exe$/i.test(r.name)) ||
             new Set(d.rows.map(r=>r.pid)).size !== d.rows.length)) {
          throw Error("The Windows process evidence could not be verified.");
        }
        setErr(null);
        setQ(d);
        if (["QUEUED", "RUNNING"].includes(d.status)) timer = setTimeout(tick, 5000);
        else refresh();
      } catch (e) {
        if (live && current()) { setQ(null); setErr(message(e)); }
      }
    };
    tick();
    return () => { live = false; clearTimeout(timer); };
  }, [current, device, openQuery, refresh, tenant, detailRevision]);

  const ask = async e => {
    e.preventDefault();
    if (posting.current || !current() || !device || !name.trim() || name.trim().length > 255) return;
    posting.current = true;
    setBusy(true); setErr(null);
    try {
      const d = await liveQuery(device, name.trim());
      if (!current()) return;
      validateQuery(d, tenant, device);
      if (d.process_name !== name.trim()) throw Error("The recorded question does not match this request.");
      setParams({ device, name: name.trim(), query: d.query_id }, { replace: true });
    } catch (e2) {
      if (current()) setErr(message(e2));
    } finally {
      posting.current = false;
      if (current()) setBusy(false);
    }
  };

  return (
      <div data-testid="edr-live-query-page" style={{ padding: "28px 34px", maxWidth: 1400 }}>
        <h1 style={{ fontSize: 22, letterSpacing: "-.01em", margin: 0 }}>Live Query</h1>
        <p style={{ maxWidth: 900, marginTop: 8, fontSize: 13, lineHeight: 1.7, opacity: 0.78 }}
           data-testid="edr-live-query-basis">
          One read-only question, answered by the endpoint when it claims the query:
          <b> which running processes match this exact name on this computer now</b>.
          Linux process names are compared on up to 15 characters.
          The Windows pilot requires an active collector and accepts only <code>winlogon.exe</code>.
          Stored telemetry is never searched — polling records when a process was
          first observed, which cannot say what is running at this moment.
        </p>

        <DeliveryReview tenant={tenant} endpoint={device || q?.endpoint_id} />
        {device ? (
          <form onSubmit={ask} style={{ display: "flex", gap: 10, alignItems: "center",
                                        margin: "18px 0 6px", flexWrap: "wrap" }}>
            <input value={name} maxLength={255} disabled={busy} onChange={(e) => setName(e.target.value)}
                   data-testid="lq-name" aria-label="Process name"
                   placeholder="Process name, e.g. mongod" className="mono"
                   style={{ maxWidth: 320, fontSize: 12.5 }} />
            <button type="submit" className="x-btn" disabled={busy || !name.trim()}
                    data-testid="lq-run">
              {busy ? <Loader2 size={13} className="x-spin" /> : <Terminal size={13} />}
              {" "}Ask this computer
            </button>
            <span className="mono" style={{ fontSize: 12, opacity: 0.75 }}
                  data-testid="lq-target">{device}</span>
          </form>
        ) : (
          <p className="x-empty" data-testid="lq-no-device" style={{ marginTop: 18 }}>
            Open a computer to ask it a question: Computers → select → Actions → Live Query.
            History for every computer in this customer is below.
          </p>
        )}

        {err && <div className="x-error" data-testid="edr-live-query-error">{String(
          err?.reason || err?.error || err)}</div>}

        {q && (
          <section data-testid="lq-result" data-query-id={q.query_id} data-status={q.status}
                   style={{ marginTop: 20, border: "1px solid rgba(128,128,128,.22)",
                            borderRadius: 12, padding: "16px 18px" }}>
            <div style={{ display: "flex", justifyContent: "space-between", gap: 16, flexWrap: "wrap" }}>
              <div>
                <div style={{ fontSize: 10.5, letterSpacing: ".06em", textTransform: "uppercase", opacity: 0.6 }}>
                  Query
                </div>
                <div className="mono" data-testid="lq-query-id" style={{ fontSize: 13 }}>{q.query_id}</div>
              </div>
              <Status status={q.status} />
            </div>

            {/* The question and the target, beside the answer. */}
            <div data-testid="lq-asked" style={{ marginTop: 10, fontSize: 12.5, lineHeight: 1.8 }}>
              <div style={{ opacity: 0.75 }}>{q.question}</div>
              <div className="mono">
                name <b>{q.process_name}</b> · on <b>{q.endpoint_id}</b>
                {q.name_truncated && (
                  <span data-testid="lq-truncated" style={{ color: "var(--amber, #d08700)" }}>
                    {" "}· compared as {q.name_compared}
                  </span>
                )}
              </div>
              {q.match_basis && (
                <div style={{ fontSize: 11.5, opacity: 0.65 }} data-testid="lq-match-basis">{q.match_basis}</div>
              )}
            </div>

            <p style={{ fontSize: 12, opacity: 0.75, marginTop: 10 }} data-testid="lq-meaning">
              {["COMPLETED_NO_MATCHES", "COMPLETED_WITH_MATCHES"].includes(q.status)
                ? `Point-in-time result · ${q.collected_at ? utc(q.collected_at) : "collection time unavailable"}. This answer describes the recorded process list only.`
                : q.status_meaning}
            </p>

            <dl style={{ display: "grid", gridTemplateColumns: "auto 1fr", gap: "4px 16px",
                         fontSize: 12.5, margin: "12px 0 0" }}>
              {[["Requested by", q.requested_by],
                ["Requested (UTC)", utc(q.requested_at)],
                ["Collected (UTC)", utc(q.collected_at)],
                ["Matches", q.match_count == null ? "—" : String(q.match_count)],
                ["Processes examined", q.processes_examined == null ? "—" : String(q.processes_examined)],
                ["Sensor", q.sensor_version || "—"]].map(([k, v]) => (
                  <React.Fragment key={k}>
                    <dt style={{ opacity: 0.6 }}>{k}</dt>
                    <dd className="mono" style={{ margin: 0 }}>{v || "—"}</dd>
                  </React.Fragment>))}
            </dl>

            {q.rows?.length ? (
              <table className="mono" data-testid="lq-rows"
                     style={{ width: "100%", borderCollapse: "collapse", fontSize: 12, marginTop: 14 }}>
                <thead>
                  <tr style={{ textAlign: "left", opacity: 0.6, fontSize: 11 }}>
                    <th style={{ padding: "4px 14px 6px 0" }}>PID</th>
                    <th style={{ padding: "4px 14px 6px 0" }}>Name</th>
                    <th style={{ padding: "4px 0 6px 0" }}>Path</th>
                  </tr>
                </thead>
                <tbody>
                  {q.rows.map((r, i) => (
                    <tr key={`${r.pid}-${i}`} data-testid={`lq-row-${i}`}
                        style={{ borderTop: "1px solid rgba(128,128,128,.14)" }}>
                      <td style={{ padding: "4px 14px 4px 0" }}>{r.pid}</td>
                      <td style={{ padding: "4px 14px 4px 0" }}>{r.name || "—"}</td>
                      <td style={{ padding: "4px 0" }}>
                        {r.path || <span style={{ opacity: 0.6 }}>
                          {q.sensor_version === "win-read-1" ? "Not collected" : "not readable"}{r.path_unavailable ? ` · ${r.path_unavailable}` : ""}
                        </span>}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            ) : (
              <div className="x-empty" data-testid="lq-rows-empty" style={{ marginTop: 14 }}>
                {q.status === "COMPLETED_NO_MATCHES"
                  ? `At collection time, the sensor on ${q.endpoint_id} reported no matches for ${q.name_compared || (q.name_truncated ? "the shortened name" : q.process_name)}. This is a completed response, not a failure. The endpoint was queried directly and stored telemetry was not searched.`
                  : q.status_meaning}
              </div>
            )}

            {(typeof q.not_observed === "string" || Array.isArray(q.not_observed)) && q.not_observed.length > 0 && (
              <p style={{ fontSize: 11.5, opacity: 0.62, marginTop: 10 }} data-testid="lq-not-observed">
                This query excludes {Array.isArray(q.not_observed) ? q.not_observed.filter(x=>typeof x==="string").join(" · ") : q.not_observed}.
              </p>
            )}
            {q.sensor_version === "win-read-1" && q.status === "COMPLETED_WITH_MATCHES" &&
              <ControlReference tenant={tenant} device={q.endpoint_id} query={q.query_id} control={q.file_control}/>}
          </section>
        )}

        <section style={{ marginTop: 26 }}>
          <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
            <h2 style={{ fontSize: 13, letterSpacing: ".04em", textTransform: "uppercase", opacity: 0.7, margin: 0 }}>
              History{device ? " · this computer" : ""}
            </h2>
            <button className="x-btn" onClick={()=>{ refresh(); setDetailRevision(v=>v+1); }} data-testid="edr-live-query-refresh"
                    style={{ fontSize: 11.5 }}><RefreshCw size={12} /> Refresh</button>
          </div>
          {historyError ? <div role="alert">{String(historyError)}</div> : !list ? (
            <div className="x-empty" data-testid="edr-live-query-loading">Reading query history…</div>
          ) : !list.queries.length ? (
            <div className="x-empty" data-testid="edr-live-query-empty">
              No live query was found for this selection. The read succeeded and
              returned nothing.
            </div>
          ) : (
            <table data-testid="edr-live-query-history"
                   style={{ width: "100%", borderCollapse: "collapse", fontSize: 12.5, marginTop: 10 }}>
              <thead>
                <tr style={{ textAlign: "left", opacity: 0.6, fontSize: 11 }}>
                  <th style={{ padding: "6px 14px 8px 0" }}>Requested (UTC)</th>
                  <th style={{ padding: "6px 14px 8px 0" }}>Query</th>
                  <th style={{ padding: "6px 14px 8px 0" }}>Name asked</th>
                  <th style={{ padding: "6px 14px 8px 0" }}>Computer</th>
                  <th style={{ padding: "6px 14px 8px 0" }}>Matches</th>
                  <th style={{ padding: "6px 0 8px 0" }}>Status</th>
                </tr>
              </thead>
              <tbody>
                {list.queries.map((r, i) => (
                  <tr key={r.query_id} data-testid={`edr-live-query-history-row-${i}`}
                      data-query-id={r.query_id}
                      onClick={() => setParams({ ...(device ? { device } : {}),
                                                 query: r.query_id }, { replace: true })}
                      style={{ borderTop: "1px solid rgba(128,128,128,.14)", cursor: "pointer",
                               background: r.query_id === openQuery ? "rgba(57,183,196,.08)" : "transparent" }}>
                    <td className="mono" style={{ padding: "6px 14px 6px 0" }}>{utc(r.requested_at)}</td>
                    <td className="mono" style={{ padding: "6px 14px 6px 0" }}><button type="button" className="x-btn">{r.query_id}</button></td>
                    <td className="mono" style={{ padding: "6px 14px 6px 0" }}>{r.process_name}</td>
                    <td className="mono" style={{ padding: "6px 14px 6px 0" }}>{r.endpoint_id}</td>
                    <td className="mono" style={{ padding: "6px 14px 6px 0" }}>
                      {r.match_count == null ? "—" : r.match_count}
                    </td>
                    <td style={{ padding: "6px 0" }}>
                      <Status status={r.status} testid={`edr-live-query-history-status-${i}`} />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
          {list?.collection_basis && (
            <p style={{ fontSize: 11.5, opacity: 0.6, marginTop: 10, maxWidth: 920 }}
               data-testid="edr-live-query-collection-basis">
              {list.collection_basis} A query with no answer after {list.timeout_seconds}s is
              reported as timed out rather than left reading as though it were still running.
            </p>
          )}
        </section>
      </div>

  );
}
