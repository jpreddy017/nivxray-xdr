import React from "react";
import api from "@/lib/api";

const SID = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,79}$/;
const ORIGIN = /^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$/;
const SHA = /^[0-9a-f]{64}$/;
const style = { overflowWrap: "anywhere", fontSize: 13, lineHeight: 1.55 };

function shape(value) {
  if (Array.isArray(value)) return value.map(shape);
  if (value && typeof value === "object")
    return Object.fromEntries(Object.keys(value).sort().map(k => [k, shape(value[k])]));
  return value;
}

function bound(data, id, tenant) {
  return data?.case_id === id && data?.tenant === tenant;
}

function validReport(r) {
  return SHA.test(r?.sha256) && SHA.test(r?.report_sha256) &&
    /^[a-f0-9]{32}$/.test(r?.job_id) && Number.isSafeInteger(r.revision) &&
    r.coverage === "complete" && typeof r.verdict === "string" &&
    typeof r.signature_epoch === "string" &&
    r.engines && Object.values(r.engines).every(v => typeof v === "string") &&
    Array.isArray(r.findings) && r.findings.every(f => typeof f?.source === "string" &&
      typeof f?.summary === "string") &&
    Array.isArray(r.limitations) && r.limitations.every(s => typeof s === "string");
}

function validCase(data, id, tenant) {
  return bound(data, id, tenant) && data.schema === "nivxray.crucible.evidence.v1" &&
    data.enforcement === "DISABLED" && data.simulated === true &&
    Array.isArray(data.received_at) && Array.isArray(data.evidence) &&
    data.received_at.length === data.evidence.length &&
    data.received_at.every(s => typeof s === "string") &&
    data.evidence.every(e => e?.tenant === tenant && e.source === "crucible-dev" &&
      SHA.test(e.event_id) && validReport(e.report) && e.observed?.sha256 === e.report.sha256 &&
      ORIGIN.test(e.observed.endpoint) && ORIGIN.test(e.observed.event_id) &&
      typeof e.observed.observed_at === "string" && typeof e.observed.kind === "string" &&
      typeof e.observed.process === "string" &&
      (e.observed.ancestry === undefined || (Array.isArray(e.observed.ancestry) &&
        e.observed.ancestry.every(s => typeof s === "string"))) &&
      (["analysis.result.v1", "analysis.revised.v1"].includes(e.kind) ||
       (e.kind === "intelligence.matched.v1" && typeof e.intelligence?.reference === "string" &&
        ["review", "withdrawn"].includes(e.intelligence.disposition)))) &&
    Array.isArray(data.matches) && data.matches.every(m =>
      m?.capability_not_verdict === true && m.level === "CORRELATION_SUPPORTED" &&
      Array.isArray(m.signal_ids) && m.signal_ids.length === 2 &&
      m.signal_ids.every(key => data.evidence.some(e => e.event_id === key)));
}

function Report({ path, expected, id, tenant }) {
  const [state, set] = React.useState(null);
  const active = React.useRef(null);
  React.useEffect(() => () => active.current?.abort(), []);
  async function retrieve() {
    active.current?.abort();
    const request = new AbortController();
    active.current = request;
    set("loading");
    try {
      const { data } = await api.get(path + "/reports/" + expected.report_sha256, {
        signal: request.signal, timeout: 8000,
      });
      if (!bound(data, id, tenant) || !validReport(data.report) ||
          JSON.stringify(shape(data.report)) !== JSON.stringify(shape(expected))) throw Error();
      if (!request.signal.aborted) set(data.report);
    } catch {
      if (!request.signal.aborted) set("unavailable");
    }
  }
  if (state && typeof state === "object") return (
    <div data-testid="crucible-report">
      <strong>Static assessment · {state.verdict}</strong>
      <div>Job {state.job_id} · Revision {state.revision}</div>
      <div>Scope {state.coverage} · Signature epoch {state.signature_epoch}</div>
      <div>{Object.entries(state.engines).map(([engine, v]) => engine + " " + v).join(" · ")}</div>
      <ul>{state.findings.map((f, i) => <li key={i}>{f.summary} <code>{f.source}</code></li>)}</ul>
      {state.limitations.map((note, i) => <p key={i}>{note}</p>)}
      <button type="button" className="rl-domain-link" onClick={() => set(null)}>Close report</button>
    </div>
  );
  return (
    <>
      <button type="button" className="rl-domain-link" disabled={state === "loading"}
              onClick={retrieve} data-testid="crucible-open-report">
        {state === "loading" ? "Checking report…" : "View static report"}
      </button>
      {state === "unavailable" && <p role="status">Report unavailable or inconsistent with this case.</p>}
    </>
  );
}

export default function CrucibleEvidence({ id, tenant }) {
  const path = "/integrations/crucible-edr/cases/" + encodeURIComponent(id);
  const [data, set] = React.useState(null);
  React.useEffect(() => {
    if (typeof id !== "string" || typeof tenant !== "string" || !SID.test(id) || !SID.test(tenant)) {
      set(false);
      return;
    }
    const request = new AbortController();
    api.get(path, { signal: request.signal, timeout: 8000 })
      .then(({ data }) => {
        if (!request.signal.aborted) set(validCase(data, id, tenant) ? data : false);
      })
      .catch(() => { if (!request.signal.aborted) set(false); });
    return () => request.abort();
  }, [id, tenant, path]);

  return (
    <section className="rl-section" data-testid="crucible-evidence" style={style}>
      <h3 className="rl-section-title">Crucible static evidence</h3>
      {data === null ? <p role="status">Checking case access…</p> :
       !bound(data, id, tenant) ? <p role="status">Evidence unavailable for this case.</p> :
       <>
         <p>Development fixture · Audit only · Endpoint actions disabled</p>
         {data.evidence.length === 0 && <p>No linked evidence.</p>}
         {data.evidence.map((e, i) => (
           <article key={e.event_id} style={{ marginBlock: 12 }}>
             <strong>{e.observed.endpoint} · {e.observed.kind} · {e.observed.event_id}</strong>
             <div>Observed {e.observed.observed_at} · Received {data.received_at[i]}</div>
             <div>Process {e.observed.process}</div>
             {e.observed.ancestry?.length > 0 && <div>Recorded ancestry {e.observed.ancestry.join(" · ")}</div>}
             <div>File SHA-256 <code>{e.report.sha256}</code></div>
             <div>Report SHA-256 <code>{e.report.report_sha256}</code></div>
             {e.kind === "intelligence.matched.v1" ?
               <div>Intelligence {e.intelligence.reference} · {e.intelligence.disposition}
                 {data.matches.some(m => m.signal_ids[1] === e.event_id) &&
                   <span> · Correlated with the earlier static report</span>}
               </div> :
               <Report path={path} expected={e.report} id={id} tenant={tenant} />}
           </article>
         ))}
       </>}
    </section>
  );
}
