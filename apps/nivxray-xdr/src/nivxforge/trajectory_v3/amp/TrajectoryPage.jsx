import { ChevronDown, ChevronLeft, ChevronRight, Info, Search, X } from "lucide-react";
import React, { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { Link, useNavigate, useSearchParams } from "react-router-dom";
import { sandboxEnabled, stagePivot, useSandboxScope } from "@/nivxforge/components/SandboxPivot";
import { eventDigest, sha256 } from "./fileDigest";
import FileAnalysisDialog from "./FileAnalysisDialog";
import DeliveryReview from "@/nivxforge/components/DeliveryReview";
import { activeTenant } from "@/lib/tenant";
import api from "@/lib/api";
import { fileSightings } from "@/nivxforge/edrApi";
import {
  CUSTOMER_NONE, CUSTOMER_PENDING, CUSTOMER_READY, CUSTOMER_SEALED,
  useActingCustomer,
} from "@/lib/actingCustomer";
import { ActivityDetails, ActivityList } from "./Activity";
import { NetworkSummary } from "./Artifacts";
import { AttackPanel } from "./AttackStrip";
import { DeepLinkBanner } from "./DeepLinkBanner";
import { hasTechnique } from "./attack";
import { deepLinkFromError, deepLinkFromFocus, LOOKUP_AMBIGUOUS, LOOKUP_INCOMPLETE,
         selectedFor } from "./deeplink";
import { FiltersPanel } from "./Filters";
import Grid from "./Grid";
import Header from "./Header";
import { Legend } from "./Glyphs";
import { ApprovalDialog, ContextMenu } from "./Menu";
import { buildModel, DEFAULT_ON, lineage, matches, passes, presentKinds } from "./model";
import Navigator from "./Navigator";
import { perfEvents } from "./perf";
import { C, CSS, DAY } from "./theme";
import { readCollapsed, setCollapsedGlobal } from "../../EdrSidebar";

const PANEL_KEY = "nvx.dt.panelW", PANEL_MIN = 320, PANEL_DEFAULT = 336;

const iso = (ms) => new Date(ms).toISOString();

// A refusal, a timeout and a broken service are DIFFERENT facts, and only a
// retryable one is offered Retry: re-issuing a refusal cannot change it.
export function classifyReadError(e) {
  const status = e?.response?.status;
  const detail = e?.response?.data?.detail;
  const reason = typeof detail === "string" ? detail
    : detail?.reason || detail?.error || null;
  if (status === 403) {
    return { kind: "DENIED", title: "Access denied", retryable: false,
      text: reason || "This customer's trajectory evidence is not authorised "
        + "for your session. Nothing was read." };
  }
  if (status === 404) {
    return { kind: "NOT_RESOLVED", title: "Device not resolved", retryable: false,
      text: reason || "No endpoint entity matches this device in the acting "
        + "customer, so no trajectory was opened." };
  }
  if (e?.code === "ECONNABORTED") {
    return { kind: "TIMEOUT", title: "Trajectory unavailable", retryable: true,
      text: "The trajectory request timed out. Evidence could not be loaded; "
        + "this does not mean the endpoint had no activity." };
  }
  return { kind: "FAILED", title: "Trajectory unavailable", retryable: true,
    text: "The trajectory request failed. Evidence is unavailable for this "
      + "range. Retry the request or check the backend service." };
}

// A REFUSED read is not an investigation. Rendering the canvas underneath the
// refusal — ATT&CK still "loading", zero indicators, device actions offered —
// dresses unavailable evidence as a completed, clean investigation. When the
// read was refused outright, this is the whole page: one statement of what was
// refused, and the way back to the incident the analyst came from.
function RefusedRead({ err, device, incidentId, t0, t1 }) {
  const win = `${new Date(t0).toISOString().slice(0, 16).replace("T", " ")} – `
    + `${new Date(t1).toISOString().slice(0, 16).replace("T", " ")} UTC`;
  return (
    <div className="v3amp" data-testid="v3-page" data-refused={err.kind}
         style={{ color: C.text, padding: "20px 24px", background: C.page, minHeight: "100%" }}>
      <style>{CSS}</style>
      <div role="alert" data-testid="v3-read-error" data-error-kind={err.kind} data-retryable="false"
           style={{ maxWidth: 760, padding: "22px 24px", border: `1px solid ${C.amber}`, borderRadius: 12,
                    background: C.panel, color: C.text }}>
        <strong style={{ fontSize: 18 }}>{err.title}</strong>
        <p style={{ marginTop: 10 }}>{err.text}</p>
        <p data-testid="v3-refused-request" style={{ color: C.muted, fontSize: 12.5 }}>
          Requested: device <span className="mono">{device || "not stated"}</span> · {win}
        </p>
        <p data-testid="v3-refused-meaning" style={{ color: C.muted, fontSize: 12.5 }}>
          No evidence was read, so this page shows no activity, no indicators and
          no device actions. An empty trajectory here would not mean the device
          was quiet — it means nothing was returned to judge.
        </p>
        {incidentId && (
          <Link to={`/xdr/incidents/${encodeURIComponent(incidentId)}`} className="v3-link"
                data-testid="v3-refused-return" style={{ fontSize: 13.5 }}>
            ← Return to XDR incident ↗
          </Link>
        )}
      </div>
    </div>
  );
}

function useUrlState() {
  const [params, setParams] = useSearchParams();
  const upd = useCallback((patch, replace = false) => setParams((p) => {
    const n = new URLSearchParams(p);
    for (const [k, v] of Object.entries(patch)) (v == null || v === "") ? n.delete(k) : n.set(k, String(v));
    return n;
  }, { replace }), [setParams]);
  return [params, upd];
}

function Debug({ data, timing, deep }) {
  const p = data?.e3_preview || {};
  return (
    <div data-testid="v3-debug-drawer" style={{ position: "fixed", right: 0, top: 0, bottom: 0, width: 420, zIndex: 70, background: C.tip, borderLeft: `1px solid ${C.line}`,
      padding: 16, fontSize: 12, color: C.text, overflowY: "auto", boxShadow: "-10px 0 40px rgba(0,0,0,.5)" }}>
      <b style={{ fontSize: 14 }}>Debug (preview only)</b>
      {[["engine", data?.engine_id], ["adapter", p.engine], ["data label", p.data_label], ["source", p.source || p.source_origin], ["window rows", p.window_rows],
        ["remaining older", p.remaining_older], ["returned", data?.returned], ["timing ms", JSON.stringify(timing)], ["deep link", JSON.stringify(deep)],
        ["detections basis", p.detections_basis]].map(([k, v]) => <div key={k} style={{ display: "grid", gridTemplateColumns: "120px 1fr", padding: "3px 0" }}>
        <span style={{ color: C.muted }}>{k}</span><span style={{ wordBreak: "break-all" }}>{v ?? "—"}</span></div>)}
    </div>
  );
}

export default function TrajectoryPage({ device }) {
  const customer = useActingCustomer();
  const sandbox = useSandboxScope();
  return <TrajectoryCanvas sandbox={sandbox} key={JSON.stringify([customer.state, customer.tenant, device, sandbox?.actor])}
                           device={device} customer={customer} />;
}

function TrajectoryCanvas({ device, customer, sandbox }) {
  const navigate = useNavigate();
  const [params, upd] = useUrlState();
  const [now, setNow] = useState(Date.now);
  const [autoRefresh, setAutoRefresh] = useState(true);
  const perf = Number(params.get("perf") || 0);
  // A cross-product deep link from an XDR incident states the range the
  // incident is ABOUT (`time_start`/`time_end`). Opening on "the last 24
  // hours" instead would silently show a different period than the link
  // promised. In-canvas navigation still writes t0/t1, which wins.
  const linkMs = (k) => {
    const v = params.get(k);
    if (!v) return 0;
    const ms = Date.parse(v);
    return Number.isFinite(ms) ? ms : 0;
  };
  const linkT0 = linkMs("time_start"), linkT1 = linkMs("time_end");
  const atMs = linkMs("at");
  // The pair is used or ignored TOGETHER. Using a stated start with "now" as
  // the end opens a window the link never described — wider than the evidence
  // and anchored on the present instead of the incident.
  let winT0 = 0, winT1 = 0;
  if (linkT0 && linkT1 > linkT0) { winT0 = linkT0; winT1 = linkT1; }
  else if (atMs) {
    // An instant, not a range: open the UTC day containing it, which is the
    // unit this canvas already navigates by.
    winT0 = Math.floor(atMs / DAY) * DAY;
    winT1 = winT0 + DAY;
  }
  const t0 = Number(params.get("t0")) || winT0 || now - DAY;
  const followNow = params.get("follow") === "1" || (!params.has("t1") && !winT1);
  const t1 = followNow ? now : Number(params.get("t1")) || winT1 || now;
  const view = useMemo(() => ({ t0, t1 }), [t0, t1]);
  const q = params.get("q") || "", fp = params.get("f"), isoId = params.get("iso"), wanted = params.get("event"), att = params.get("att");
  const sev = params.get("sev"), ioc = params.get("ioc"), scenario = params.get("scenario") || undefined;
  const [present, setPresent] = useState(() => new Set());
  const filters = useMemo(() => new Set(fp ? fp.split(",") : [...DEFAULT_ON, ...present]), [fp, present]);
  const [data, setData] = useState(null);
  const [older, setOlder] = useState({ events: [], cursor: null });
  const [loading, setLoading] = useState(false);
  const [readError, setReadError] = useState(null);
  const [olderError, setOlderError] = useState(null);
  const loadedScope = useRef(null);
  const pollScheduled = useRef(false);
  const activePoll = useRef(null);
  // Opening a row can race the 10 s refresh. Stopping the timer alone
  // leaves an earlier request free to evict the selection. Invalidate
  // that request even when the transport has already resolved.
  const pausePoll = useCallback(() => {
    const poll = activePoll.current;
    if (!poll || poll.id !== req.current) return;
    activePoll.current = null;
    req.current += 1;
    poll.ac.abort();
    setLoading(false);
  }, []);
  const [lastUpdated, setLastUpdated] = useState(null);
  const olderRequest = useRef(null);
  const [retry, setRetry] = useState(0);
  const [details, setDetails] = useState(false);
  const [hover, setHover] = useState(null);
  const [showF, setShowF] = useState(false);
  const [menu, setMenu] = useState(null);
  const [analysis, setAnalysis] = useState(null);
  const closeAnalysis = useCallback(() => setAnalysis(null), []);
  const [approval, setApproval] = useState(null);
  const [notice, setNotice] = useState(null);
  const [deep, setDeep] = useState(null);
  const [focusRetry, setFocusRetry] = useState(0);
  const [focusScope, setFocusScope] = useState(null);
  const [dbg, setDbg] = useState(false);
  const [legend, setLegend] = useState(false);
  const [netSum, setNetSum] = useState(false);
  const [approvals, setApprovals] = useState({});
  const [devPending, setDevPending] = useState({});
  const [colW, setColW] = useState(24);
  // A pivot from File Trajectory carries the sighting that sent the analyst
  // here. If this canvas has nothing for that day, the sighting must stay on
  // screen with the reason the two reads disagree — not be replaced by a bare
  // "no activity", which reads as a denial of evidence that does exist.
  const sightingId = params.get("sighting");
  const shaParam = params.get("sha256");
  const [sourceSighting, setSourceSighting] = useState(null);
  const [expanded, setExpanded] = useState(() => new Set());
  const [hitIdx, setHitIdx] = useState(-1);
  const [draft, setDraft] = useState(q);
  useEffect(() => setDraft(q), [q]);
  const returnTo = useRef(false), req = useRef(0), timing = useRef({}), pendingJump = useRef(false);
  const wsRef = useRef(null);
  const [railed, setRailed] = useState(readCollapsed);
  useEffect(() => { const on = (e) => setRailed(!!e.detail); window.addEventListener("nvx-sidebar", on); return () => window.removeEventListener("nvx-sidebar", on); }, []);
  const panelMax = useCallback(() => Math.max(PANEL_MIN, Math.floor((wsRef.current?.clientWidth || 1600) * 0.4)), []);
  const [panelW, setPanelW] = useState(() => { const v = Number(sessionStorage.getItem(PANEL_KEY)); return v >= PANEL_MIN ? v : PANEL_DEFAULT; });
  const setPanel = useCallback((w) => {
    const v = Math.round(Math.min(panelMax(), Math.max(PANEL_MIN, w)));
    setPanelW(v);
    try { sessionStorage.setItem(PANEL_KEY, String(v)); } catch { /* ok */ }
  }, [panelMax]);
  useEffect(() => {
    const o = new ResizeObserver(() => setPanelW((w) => Math.min(panelMax(), Math.max(PANEL_MIN, w))));
    wsRef.current && o.observe(wsRef.current);
    return () => o.disconnect();
  }, [panelMax]);
  const dragPanel = (e) => {
    e.preventDefault();
    const right = wsRef.current.getBoundingClientRect().right;
    const mv = (ev) => setPanel(right - ev.clientX);
    const up = () => { window.removeEventListener("mousemove", mv); window.removeEventListener("mouseup", up); document.body.style.cursor = ""; };
    document.body.style.cursor = "col-resize";
    window.addEventListener("mousemove", mv); window.addEventListener("mouseup", up);
  };
  const gridH = useRef(Math.max(420, (typeof window !== "undefined" ? window.innerHeight : 1000) - 470)).current;
  const say = useCallback((m) => { setNotice(m); setTimeout(() => setNotice((n) => (n === m ? null : n)), 4500); }, []);
  const url = `/edr/endpoints/${encodeURIComponent(device)}/trajectory`;

  const scope = `${customer.state}|${customer.tenant}|${winT0}|${winT1}|${url}|${params.get("t0") || "rolling"}|${params.get("t1") || "now"}|${perf}|${scenario || ""}|${params.get("follow") || ""}`;
  useEffect(() => {
    const changed = loadedScope.current !== scope;
    loadedScope.current = scope;
    const automatic = !changed && pollScheduled.current;
    pollScheduled.current = false;
    if (automatic && (!autoRefresh || details)) {
      setLoading(false);
      return undefined;
    }
    setReadError(null);
    setOlderError(null);
    if (perf) {
      const t = performance.now();
      setData({ events: perfEvents(perf, now), lane_axis: { lanes: [] }, computer: { hostname: `PERF-${perf}` }, activity: { days: [] },
        e3_preview: { window_rows: perf, data_label: "PERF FIXTURE (client-side rows, not evidence)", detections_all: [] } });
      timing.current.gen = Math.round(performance.now() - t);
      return undefined;
    }
    const ac = new AbortController(), id = ++req.current, t = performance.now();
    if (automatic) activePoll.current = { id, ac };
    if (changed) {
      setData(null);
      setOlder({ events: [], cursor: null });
      setLastUpdated(null);
    }
    // Tenant-scoped evidence is not requested before the server resolved a
    // customer, and a customer the authority refused is stated as a refusal.
    if (customer.state === CUSTOMER_PENDING) { setLoading(true); return undefined; }
    if (customer.state !== CUSTOMER_READY) {
      setLoading(false);
      setReadError(customer.state === CUSTOMER_SEALED
        ? { kind: "DENIED", title: "Access denied", retryable: false,
            text: "The customer context for this session could not be "
              + "established, so no customer's evidence may be read." }
        : { kind: "NO_CUSTOMER", title: "Select a customer", retryable: false,
            neutral: true,
            text: "NivXForge has no default customer. Choose the customer "
              + "that owns this device to read its trajectory." });
      return undefined;
    }
    setLoading(true);
    api.get(url, { params: { presentation: "v3", time_start: iso(t0), time_end: iso(t1), lane_start: 0, lane_end: 100000, limit: 500, scenario }, signal: ac.signal })
      .then(({ data: d }) => { if (id !== req.current) return; const response = d?.v3 || d; if (!response || /UNAVAILABLE|FAILED_CLOSED|NOT_RESOLVED/.test(String(response.state || ""))) { throw new Error("Trajectory evidence contract unavailable"); } timing.current.fetch = Math.round(performance.now() - t); setData(d.v3 || d); setLastUpdated(Date.now()); if (pendingJump.current) { returnTo.current = true; pendingJump.current = false; } setOlder({ events: [], cursor: (d.v3 || d)?.e3_preview?.older_cursor || null }); })
      .catch((e) => { if (id === req.current && e?.name !== "CanceledError") setReadError(classifyReadError(e)); })
      .finally(() => {
        if (activePoll.current?.id === id) activePoll.current = null;
        if (id === req.current) setLoading(false);
      });
    return () => {
      if (activePoll.current?.id === id) activePoll.current = null;
      req.current += 1;
      ac.abort();
      olderRequest.current?.abort();
      olderRequest.current = null;
    };
    // Selection and pause are read only when a scheduled request starts.
    // Changing either must not initiate a new history request.
  }, [url, t0, t1, perf, scenario, retry, customer.state, customer.tenant, scope]); // eslint-disable-line react-hooks/exhaustive-deps
  // Poll only after the previous read finishes. Keep inspections and older
  // pages stable; returning to the activity list resumes head refreshes.
  useEffect(() => {
    if (!autoRefresh || perf || loading || details || older.events.length || readError || !data) return undefined;
    const tick = () => {
      if (document.visibilityState !== "visible" || olderRequest.current) return;
      pollScheduled.current = true;
      setNow(Date.now());
      setRetry((n) => n + 1);
    };
    const timer = window.setInterval(tick, 10000);
    const visible = () => { if (document.visibilityState === "visible") tick(); };
    document.addEventListener("visibilitychange", visible);
    return () => { window.clearInterval(timer); document.removeEventListener("visibilitychange", visible); };
  }, [autoRefresh, perf, loading, details, older.events.length, readError, !!data]); // eslint-disable-line

  const fetchHours = useCallback((day) => ((perf || customer.state !== CUSTOMER_READY) ? Promise.resolve(null) : api.get(`${url}/hours`, { params: { day } }).then(({ data: d }) => d.hours)), [url, perf, customer.state]);
  const loadOlder = async () => {
    if (loading || olderRequest.current || !older.cursor) return;
    const id = req.current;
    const ac = new AbortController();
    olderRequest.current = ac;
    setLoading(true);
    setOlderError(null);
    try {
      const { data: d } = await api.get(url, { params: { presentation: "v3", time_start: iso(t0), time_end: iso(t1), lane_start: 0, lane_end: 100000, limit: 500, before: older.cursor, scenario }, signal: ac.signal });
      if (id !== req.current) return;
      const r = d?.v3 || d;
      if (!r || /UNAVAILABLE|FAILED_CLOSED|NOT_RESOLVED/.test(String(r.state || ""))) throw new Error("Trajectory evidence contract unavailable");
      if (r.e3_preview?.older_cursor === older.cursor) throw new Error("Trajectory cursor did not advance");
      setOlder((o) => ({ events: [...(r.events || []), ...o.events], cursor: r?.e3_preview?.older_cursor || null }));
    } catch (e) { if (id === req.current) setOlderError("Older evidence could not be loaded. Previously loaded evidence is retained; retry to continue."); } finally { if (olderRequest.current === ac) olderRequest.current = null; if (id === req.current) setLoading(false); }
  };
  // Demand comes from a user gesture, never a render/resize or an automatic retry loop.
  const requestOlder = () => { if (!olderError) void loadOlder(); };

  const os = String(data?.computer?.platform || JSON.stringify(data?.computer?.operating_system || "")).toLowerCase();
  const platform = /mac/.test(os) ? "macos" : /linux|ubuntu|debian|rhel/.test(os) ? "linux" : "windows";
  const model = useMemo(() => {
    const t = performance.now();
    const m = buildModel([...older.events, ...(data?.events || [])], data?.lane_axis?.lanes || [], platform);
    timing.current.model = Math.round(performance.now() - t);
    return m;
  }, [data, older.events, platform]);
  const isoItem = isoId ? model.items.find((it) => it.ev.event_iid === isoId) : null;
  useEffect(() => { setPresent(presentKinds(model.items)); }, [model]);
  useEffect(() => { window.__v3perf = { ...timing.current, n: model.total, cols: model.ncol, rows: model.rows.length }; }, [model]);
  // Read the originating sighting only when this canvas came up empty for the
  // range: that is the only moment the analyst needs it kept on screen.
  useEffect(() => {
    if (!sightingId || !shaParam || loading || readError || customer.state !== CUSTOMER_READY) return;
    if (!data || model.items.length) { setSourceSighting(null); return; }
    let live = true;
    fileSightings(shaParam, 1, "", sightingId)
      .then((d) => {
        if (!live) return;
        if (d?.tenant !== customer.tenant || d?.sha256?.toLowerCase() !== shaParam.toLowerCase()) {
          throw Error("Sighting response did not match the requested customer and file.");
        }
        const row = (d?.endpoints || []).filter(e => e.endpoint_id === device).flatMap((e) => e.sightings || [])
          .find((s) => s.raw_id === sightingId);
        setSourceSighting(row ? { ...row, _read: d } : { _missing: true });
      })
      .catch(() => { if (live) setSourceSighting({ _unreadable: true }); });
    return () => { live = false; };
  }, [sightingId, shaParam, data, model.items.length, loading, readError, customer.state, customer.tenant, device]);

  const lin = useMemo(() => (isoItem ? lineage(model, isoItem) : null), [model, isoItem]);
  const shown = useMemo(() => model.items.filter((it) => passes(it, filters) && matches(it, q) && (!lin || lin.has(it.actorIid) || lin.has(it.targetIid))
    && (!att || hasTechnique(it, att)) && (!sev || it.ev.e3_detection?.severity === sev)
    && (!ioc || (it.ev.e3_detection && (it.ev.e3_detection.rule_id || it.ev.e3_detection.name) === ioc))), [model, filters, q, lin, att, sev, ioc]);
  useEffect(() => {
    const k = (e) => { if (e.key === "Escape" && (att || sev || ioc)) upd({ att: null, sev: null, ioc: null }); };
    window.addEventListener("keydown", k);
    return () => window.removeEventListener("keydown", k);
  }); // eslint-disable-line
  const vmodel = useMemo(() => {
    if (shown.length === model.items.length) return model;
    const keep = new Set(shown.flatMap((it) => [it.target?.key, it.actor?.key]));
    return { ...model, rows: model.rows.filter((r) => keep.has(r.key)) };
  }, [model, shown]);
  const hits = useMemo(() => {
    if (!q) return null;
    const n = q.toLowerCase();
    return new Set(vmodel.rows.filter((r) => [r.label, r.path, r.hash].some((v) => v && String(v).toLowerCase().includes(n))).map((r) => r.key));
  }, [vmodel, q]);
  const sel = selectedFor(model.items, wanted);
  const dets = (data?.e3_preview?.detections_all || []).map((d) => ({ ...d, ms: d.ms || Date.parse(d.at) }));

  const select = useCallback((it, center = false) => {
    pausePoll();
    if (center) returnTo.current = true;
    setDeep({ state: "FOCUSED", id: it.ev.event_iid });
    setDetails(true);
    setNetSum(false);
    upd({ event: it.ev.event_iid });
  }, [upd, pausePoll]);

  useEffect(() => {
    if (!data || !wanted || perf) return;
    if (model.items.some((it) => it.ev.event_iid === wanted)) {
      if (deep?.id !== wanted || deep.state !== "FOCUSED") { setDeep({ state: "FOCUSED", id: wanted }); setDetails(true); returnTo.current = true; }
      return;
    }
    if (deep?.id === wanted && deep.scope === url && deep.state !== "LOCATING") return;
    const ac = new AbortController(); let active = true;
    setDeep({ state: "LOCATING", id: wanted, scope: url });
    // A SCOPED lookup is the supported narrowing action. The bounds only ever narrow the
    // search: tenant and endpoint are fixed server-side, and the server reports the scope back
    // so a window-complete search is never presented as a search of retained history.
    const fromFile = params.get("source") === "file_search" ? params.get("observation_id") : null;
    const lookupWindow = focusScope || (fromFile ? { t0, t1 } : null);
    const focusParams = { event_iid: wanted, ...(fromFile ? { observation_id: fromFile } : {}), ...(lookupWindow ? { time_start: new Date(lookupWindow.t0).toISOString(), time_end: new Date(lookupWindow.t1).toISOString() } : {}) };
    api.get(`${url}/focus`, { params: focusParams, signal: ac.signal }).then(({ data: f }) => {
      if (!active) return;
      if (fromFile && f.state === "FOCUS_RESOLVED" && f.focus?.event_iid) {
        const instant = Date.parse(f.focus.observed_at || f.focus.timestamp || "");
        upd({event: f.focus.event_iid, source: null, ...(Number.isFinite(instant) ? {t0: instant - 1000, t1: instant + 1001, follow: null} : {})}, true);
        return;
      }
      // An UNFINISHED lookup keeps its own state: it is never rendered as "not found", and no
      // row is selected in its place. An AMBIGUOUS identifier is offered, never narrowed here.
      const d = deepLinkFromFocus(f, { id: wanted, scope: url, attempt: focusRetry });
      setDeep(d);
      if (d.state === "OUTSIDE_PAGE") upd({ t0: d.window.t0, t1: d.window.t1, follow: null }, true);
    }).catch(() => { if (active) setDeep(deepLinkFromError(wanted, { scope: url, attempt: focusRetry })); });
    return () => { active = false; ac.abort(); };
  }, [data, wanted, model, url, focusRetry, focusScope]); // eslint-disable-line

  // Detection jump: one history entry (Back restores the prior range); ±30 min window centred on the detection.
  const jump = async (d) => {
    let id = d.event_iid, ms = d.ms;
    if (!id) {
      setLoading(true);
      try { const { data: f } = await api.get(`${url}/focus`, { params: { observation_id: d.observation_id } });
        if (f?.state === LOOKUP_INCOMPLETE || f?.state === LOOKUP_AMBIGUOUS) {
          setLoading(false);
          setDeep(deepLinkFromFocus(f, { id: d.observation_id, scope: url, attempt: focusRetry }));
          return;
        }
        id = f?.focus?.event_iid; ms = ms || Date.parse(f?.focus?.observed_at || ""); }
      catch (e) { say(`Could not locate that detection: ${e.message}`); setLoading(false); return; }
      setLoading(false);
    }
    if (!id) { say("That event could not be resolved in retained evidence."); return; }
    setDeep(null); setDetails(true); setNetSum(false); returnTo.current = true; pendingJump.current = true;
    upd({ event: id, follow: null, ...(ms ? { t0: Math.round(ms - 30 * 60_000), t1: Math.round(Math.min(ms + 30 * 60_000, now)) } : {}) });
  };

  const span = t1 - t0;
  const setView = (v) => upd({ t0: Math.round(v.t0), t1: Math.round(Math.min(v.t1, now)), follow: v.t1 >= now - 1000 ? "1" : null });
  const nav = (k) => () => ({
    last24: () => upd({ t0: null, t1: null, at: null, time_start: null, time_end: null, follow: null }), now: () => setView({ t0: now - span, t1: now }), prev: () => setView({ t0: t0 - span, t1: t1 - span }),
    next: () => setView({ t0: Math.min(t0 + span, now - span), t1: Math.min(t1 + span, now) }),
    fit: () => { const g = document.querySelector('[data-testid="v3-grid"]'); setColW(Math.max(1.5, Math.min(48, ((g?.clientWidth || 1200) - 300) / Math.max(1, vmodel.ncol)))); },
    reset: () => { upd({ t0: null, t1: null, follow: null, time_start: null, time_end: null, at: null, q: null, f: null, iso: null, event: null, att: null }); setColW(24); setExpanded(new Set()); setDetails(false); },
    zin: () => setColW((w) => Math.min(48, w * 1.25)), zout: () => setColW((w) => Math.max(1.5, w * 0.8)),
  })[k]();
  const step = (d) => { if (!shown.length) return; const i = (hitIdx + d + shown.length) % shown.length; setHitIdx(i); select(shown[i], true); };
  const copy = async (v) => {
    try { await navigator.clipboard.writeText(v); say("Copied to clipboard"); }
    catch { say("Clipboard unavailable. Select the value and copy it manually."); }
  };
  const openMenu = (e, it, file) => {
    e.stopPropagation();
    setHover(null);
    const rect = e.currentTarget.getBoundingClientRect();
    setMenu({ x: e.clientX || rect.left, y: e.clientY || rect.bottom, it, file });
  };
  const origin = menu?.it?.ev;
  const canAnalyze = !!(origin && origin.event_iid && sandbox && customer.state === CUSTOMER_READY &&
    sandbox.tenant === customer.tenant && !perf && !scenario && !loading && !readError &&
    model.items.includes(menu.it) && /REAL PRODUCTION EVIDENCE/i.test(data?.e3_preview?.data_label || "") &&
    [data.tenant, data.tenant_id, data.computer?.tenant_id, origin.tenant, origin.tenant_id]
      .every(id => id == null || id === sandbox.tenant));
  const reviewAllowed = analysis && sandbox && sandbox.actor === analysis.actor &&
    sandbox.tenant === analysis.tenant && customer.state === CUSTOMER_READY &&
    customer.tenant === analysis.tenant && !readError && !perf && !scenario;
  useEffect(() => {
    if (analysis && !reviewAllowed) closeAnalysis();
  }, [analysis, reviewAllowed, closeAnalysis]);
  const openWorkspace = () => {
    const handoff = reviewAllowed && stagePivot(sandbox, analysis.digest, analysis.source);
    closeAnalysis();
    if (!handoff) { say("The analyst session changed. Reopen the trajectory."); return; }
    const event = analysis.source.eventId;
    // Keep the exact event on the previous history entry when returning from a report.
    if (wanted !== event) upd({ event }, true);
    navigate("/edr/crucible/analysis", handoff);
  };
  const onAction = (a, v) => {
    const it = menu?.it;
    setMenu(null);
    if (a === "copy-hash" || a === "copy-path") copy(v);
    else if (a === "search") { upd({ q: v }); setHitIdx(-1); }
    else if (a === "isolate") upd({ iso: v.ev.event_iid });
    else if (a === "file-analysis") {
      if (!canAnalyze || activeTenant() !== sandbox.tenant || !sha256(v) || v !== (menu.file ? sha256(menu.file.digest) : eventDigest(it))) {
        say("Reopen this file from the current customer's trajectory.");
        return;
      }
      const path = menu.file ? menu.file.filename : it.target?.path;
      const source = {
        role: menu.file?.role || (it.targetIid ? "Executed image" : "File"),
        filename: String(path || "").split(/[\\/]/).pop().slice(-180),
        device: data.computer?.hostname || device,
        observed: Number.isFinite(origin.timestamp_instant_ms) ? iso(origin.timestamp_instant_ms) : null,
        eventId: origin.event_iid,
      };
      setAnalysis({ digest: v, source, tenant: sandbox.tenant, actor: sandbox.actor });
    }
    // The file investigation is its own surface: open it in a new tab so this
    // device canvas, and whatever the analyst was reading on it, stays put.
    else if (a === "file-trajectory") {
      window.open(`/edr/files?sha256=${encodeURIComponent(v)}`,
                  "_blank", "noopener,noreferrer");
    }
    else if (a === "forensic-snapshot") {
      window.open("/edr/forensics?device=" + encodeURIComponent(v || device) + "&section=snapshot",
                  "_blank", "noopener,noreferrer");
    }
    else if (a === "live-query") {
      // Preselect this computer; the question is asked on the Live Query page
      // so the analyst sees what was checked next to the answer.
      window.open(`/edr/live-query?device=${encodeURIComponent(v || device)}`,
                  "_blank", "noopener,noreferrer");
    }
    else if (a === "pivot") say(`${v} opens in the XDR console (not wired in this preview)`);
    else if (a === "approve") setApproval({ action: v, it: menu?.deviceOnly ? null : it, device: !!menu?.deviceOnly, target: menu?.deviceOnly || v === "ISOLATE_DEVICE" ? data?.computer?.hostname || device : it?.target?.path || it?.target?.label });
  };
  // §14 · Actions go to E1's DURABLE response authority (POST /api/edr/response/actions).
  // The E3 preview approval endpoint and its in-memory ApprovalStore are NOT production
  // dependencies and are never called. E1 owns authenticated principal -> server-derived
  // customer -> target validation -> policy -> durable approval -> authorized dispatch ->
  // execution -> independent verification -> audit, and ACCEPTED != EXECUTED != VERIFIED.
  // An action E1's response authority does not implement is REFUSED here and never recorded:
  // showing "Approval Requested" for an action nothing can carry out would be a fabrication.
  const E1_ACTION = { ISOLATE_DEVICE: "ISOLATE_ENDPOINT", STOP_ISOLATION: "RELEASE_ISOLATION", KILL_PROCESS: "KILL_PROCESS" };
  const confirmApproval = async (extra = {}) => {
    const { action, it } = approval;
    setApproval(null);
    const verb = E1_ACTION[action];
    if (!verb) { say(`Approval refused: ${action} is not implemented by the NivXForge response authority — nothing was requested or recorded.`); return; }
    try {
      const { data: r } = await api.post("/edr/response/actions", {
        endpoint_id: device,
        action: verb,
        reason: "device trajectory",
        target: { event_iid: it?.ev.event_iid, observation_id: it?.ev.observation_id, path: it?.target?.path, pid: it?.ev.pid, ...extra },
      });
      const state = r?.state || "REQUESTED";
      say(`Approval requested — not executed. (${state})`);
      if (!it) setDevPending((p) => ({ ...p, [action]: state, ...(action === "ISOLATE_DEVICE" ? { STOP_ISOLATION: undefined } : action === "STOP_ISOLATION" ? { ISOLATE_DEVICE: undefined } : {}) }));
      if (it) setApprovals((a) => ({ ...a, [it.ev.event_iid]: [...(a[it.ev.event_iid] || []), { action, state }] }));
    } catch (e) { say(`Approval not recorded: ${e.response?.data?.detail?.reason || e.response?.data?.detail?.error || e.message}`); }
  };
  const filtered = shown.length !== model.items.length;
  const isoSt = String((data?.computer?.isolation && typeof data.computer.isolation === "object" ? data.computer.isolation.state : data?.computer?.isolation) || data?.computer?.isolation_status || "").toUpperCase();
  const isolated = isoSt === "ISOLATED";
  const pendingIso = devPending.STOP_ISOLATION ? "STOP_ISOLATION" : devPending.ISOLATE_DEVICE ? "ISOLATE_DEVICE" : null;

  // DENIED and NOT_RESOLVED are refusals of THIS read: there is no evidence to
  // lay out and no device to act on. NO_CUSTOMER is not one — the analyst only
  // has to pick a customer, and the canvas stays in place for them.
  if (readError && (readError.kind === "DENIED" || readError.kind === "NOT_RESOLVED")) {
    return <RefusedRead err={readError} device={device} t0={t0} t1={t1}
                        incidentId={params.get("incident_id") || params.get("incidentId")} />;
  }

  return (
    <div className="v3amp" data-testid="v3-page" style={{ color: C.text, padding: "20px 24px", background: C.page, minHeight: "100%" }} onClick={() => { setMenu(null); setShowF(false); }}>
      <style>{CSS}</style>
      {!perf && !scenario && customer.state === CUSTOMER_READY &&
        <DeliveryReview tenant={customer.tenant} endpoint={device} />}
      {readError && <div role={readError.neutral ? "status" : "alert"} data-testid="v3-read-error"
        data-error-kind={readError.kind} data-retryable={String(!!readError.retryable)}
        style={{ padding: 12, marginBottom: 12, border: `1px solid ${readError.neutral ? C.line : C.amber}`, color: C.text }}>
        <strong>{readError.title}</strong><p>{readError.text}</p>
        {readError.retryable && <button className="v3-btn" data-testid="v3-retry-read" onClick={() => setRetry((n) => n + 1)}>Retry</button>}
      </div>}
      <Header data={data} device={device} dets={dets} onShare={() => copy(window.location.href)} onJump={jump} pendingIso={pendingIso}
        onActions={(e) => setMenu({ x: e.clientX - 200, y: e.clientY + 16, deviceOnly: true, device, isolated: isolated || pendingIso === "ISOLATE_DEVICE", pending: devPending })} />
      <div style={{ background: C.panel, borderRadius: 12, padding: 16, border: `1px solid ${C.line}` }}>
        <div style={{ display: "flex", gap: 14, alignItems: "center", marginBottom: 14, position: "relative" }} onClick={(e) => e.stopPropagation()}>
          <div style={{ flex: 1, display: "flex", alignItems: "center", gap: 8, background: C.page, border: `1px solid ${C.line}`, borderRadius: 20, padding: "0 8px 0 16px", height: 38 }}>
            <Search size={16} color="currentColor" data-testid="v3-search-icon" style={{ color: C.muted, flex: "none" }} />
            <input data-testid="v3-search" value={draft} placeholder="Search Device Trajectory" aria-label="Search Device Trajectory"
              onChange={(e) => setDraft(e.target.value)}
              onKeyDown={(e) => { if (e.key === "Enter") { upd({ q: draft.trim() }); setHitIdx(-1); } if (e.key === "Escape") { setDraft(""); upd({ q: null }); } }}
              style={{ flex: 1, background: "transparent", border: 0, outline: "none", color: C.text, fontSize: 14 }} />
            {q && <>
              <span data-testid="v3-search-count" style={{ fontSize: 13, color: shown.length ? C.label : C.amber, whiteSpace: "nowrap" }}>{shown.length} {shown.length === 1 ? "result" : "results"}</span>
              <button className="v3-link" data-testid="v3-search-prev" disabled={!shown.length} onClick={() => step(-1)} title="Previous result"><ChevronLeft size={16} /></button>
              <button className="v3-link" data-testid="v3-search-next" disabled={!shown.length} onClick={() => step(1)} title="Next result"><ChevronRight size={16} /></button></>}
            {(draft || q) && <button className="v3-link" data-testid="v3-search-clear" aria-label="Clear search" onClick={() => { setDraft(""); upd({ q: null }); setHitIdx(-1); }} title="Clear search"
              style={{ display: "flex", color: C.muted }}><X size={16} color="currentColor" /></button>}
            <span title="Searches SHA-256, filename, process, command line, IP, domain and user" style={{ color: C.muted, display: "flex" }}><Info size={16} /></span>
          </div>
          {filtered && <span data-testid="v3-filter-indicator" style={{ fontSize: 13, color: C.amber, whiteSpace: "nowrap" }}>{shown.length} of {model.items.length}
            <button className="v3-link" data-testid="v3-filter-reset" style={{ marginLeft: 8, fontSize: 13 }} onClick={() => upd({ f: null, q: null, iso: null, att: null, sev: null, ioc: null })}>Reset</button></span>}
          <button className="v3-link" data-testid="v3-filters" onClick={() => setShowF(!showF)} style={{ display: "flex", alignItems: "center", gap: 2 }}>Filters <ChevronDown size={15} /></button>
          {showF && <FiltersPanel present={present} applied={filters} onCancel={() => setShowF(false)} onApply={(s) => { setShowF(false); upd({ f: [...s].sort().join(",") === [...DEFAULT_ON].sort().join(",") ? null : [...s].join(",") }); }} />}
        </div>
        <DeepLinkBanner deep={deep} olderCursor={older.cursor} loading={loading} scopedNow={!!focusScope}
          onRetry={() => { setDeep(null); setFocusRetry((v) => v + 1); }}
          onNarrow={() => { setDeep(null); setFocusScope({ t0, t1 }); setFocusRetry((v) => v + 1); }}
          onWiden={() => { setDeep(null); setFocusScope(null); setFocusRetry((v) => v + 1); }}
          onCandidate={(c) => { setDeep(null); setFocusScope(null); upd({ event: c.event_iid }); }}
          onLoadOlder={loadOlder} />
        {isoItem && <div data-testid="v3-isolate-banner" style={{ fontSize: 13, marginBottom: 8, color: C.accent }}>Isolated lineage of {isoItem.target?.label} · {shown.length} events
          <button className="v3-link" data-testid="v3-isolate-restore" style={{ marginLeft: 10, fontSize: 13 }} onClick={() => upd({ iso: null })}>Restore</button></div>}
        {notice && <div data-testid={/Approval/.test(notice) ? "dt-approval-result" : "v3-notice"} onClick={() => setNotice(null)} style={{ position: "fixed", bottom: 24, left: "50%", transform: "translateX(-50%)", zIndex: 90, background: C.tip,
          border: `1px solid ${C.line}`, borderRadius: 8, padding: "10px 18px", fontSize: 13.5, boxShadow: "0 10px 30px rgba(0,0,0,.5)", animation: "v3in .15s ease-out" }}>{notice}</div>}
        <div style={{ border: `1px solid ${C.line}`, borderRadius: 10, overflow: "visible" }}>
          <Navigator days={data?.activity?.days} dets={dets} view={view} now={now} onView={setView} onJump={jump} fetchHours={fetchHours} selMs={sel?.ev.e3_detection ? sel.ev.timestamp_instant_ms : null}
            onMore={(a, b) => { try { sessionStorage.setItem("e3.dt.strip.collapsed.tab", "ioc"); sessionStorage.setItem("e3.dt.strip.collapsed", "0"); } catch { /* ok */ }
              setView({ t0: a, t1: Math.min(b, now) }); window.dispatchEvent(new Event("e3:strip-ioc")); }} />
          {!perf && customer.state === CUSTOMER_READY && <AttackPanel url={url} device={device} t0={t0} t1={t1} active={att} dets={dets} onJump={jump} onPick={(v) => upd({ att: v })}
            sev={sev} onSev={(v) => upd({ sev: v })} ioc={ioc} onIoc={(v, d) => (d?.event_iid ? upd({ ioc: v, event: d.event_iid }) : (upd({ ioc: v }), d && setTimeout(() => jump(d), 0)))} scenario={scenario} />}
          {att && <div data-testid="dt-attack-filter-banner" style={{ fontSize: 13, padding: "6px 12px", color: C.accent, background: C.panel, borderBottom: `1px solid ${C.line}` }}>
            ATT&amp;CK {att} · {shown.length} mapped events in the loaded window (observed technique, not a confirmed attack)
            <button className="v3-link" data-testid="dt-attack-filter-clear" style={{ marginLeft: 10, fontSize: 13 }} onClick={() => upd({ att: null })}>Clear</button></div>}
          <div data-testid="v3-toolbar" style={{ display: "flex", gap: 6, alignItems: "center", justifyContent: "flex-end", padding: "6px 10px", background: C.panel, borderBottom: `1px solid ${C.line}`, fontSize: 12 }}>
            <span style={{ color: C.muted, marginRight: "auto" }}>{new Date(t0).toISOString().slice(0, 16).replace("T", " ")} – {new Date(t1).toISOString().slice(0, 16).replace("T", " ")} UTC</span>
            {[["last24", "Last 24h"], ["now", "Now"], ["prev", "‹ Prev"], ["next", "Next ›"], ["fit", "Fit to evidence"], ["reset", "Reset"], ["zout", "−"], ["zin", "+"]].map(([k, l]) =>
              <button key={k} className="v3-btn" data-testid={`v3-${k}`} style={{ padding: "3px 10px", fontSize: 12 }} onClick={nav(k)}>{l}</button>)}
            <span style={{ position: "relative" }} onClick={(e) => e.stopPropagation()}>
              <button className="v3-btn" data-testid="v3-legend-toggle" style={{ padding: "3px 10px", fontSize: 12 }} onClick={() => setLegend(!legend)}>Legend</button>
              {legend && <Legend />}</span>
            <button className="v3-btn" data-testid="v3-workspace-mode" data-mode={railed ? "max" : "standard"} style={{ padding: "3px 10px", fontSize: 12 }}
              onClick={() => { setCollapsedGlobal(!railed); setPanel(railed ? PANEL_DEFAULT : PANEL_MIN); }}>{railed ? "Standard layout" : "Maximum workspace"}</button>
          </div>
          <div style={{ overflowX: "auto" }}><div ref={wsRef} data-testid="v3-workspace" style={{ display: "grid", gridTemplateColumns: `minmax(0,1fr) 6px ${panelW}px`, minWidth: 260 + 380 + 6 + PANEL_MIN }}>
            <div style={{ position: "relative", minWidth: 0 }}>
              <Grid model={vmodel} items={shown} sel={sel} onSelect={(it) => select(it)} hover={hover} setHover={setHover} colW={colW} setColW={setColW} onOlder={requestOlder}
                returnTo={returnTo} expanded={expanded} toggle={(k) => setExpanded((s) => { const n = new Set(s); n.has(k) ? n.delete(k) : n.add(k); return n; })}
                hits={hits} height={gridH} onContext={openMenu}
                onRowClick={(r) => { if (r.type === "Network") { setNetSum(true); setDetails(false); } }} />
              {q && !shown.length && !loading && <div data-testid="v3-search-empty" style={{ position: "absolute", inset: `${78}px 0 0 0`, display: "flex", flexDirection: "column",
                alignItems: "center", justifyContent: "center", gap: 10, background: C.panel, color: C.label, fontSize: 14, zIndex: 7 }}>
                <Search size={28} color="currentColor" style={{ color: C.muted }} />
                <div>No loaded events match &lsquo;<b>{q}</b>&rsquo; in {new Date(t0).toISOString().slice(0, 16).replace("T", " ")} – {new Date(t1).toISOString().slice(0, 16).replace("T", " ")} UTC.</div>
                {older.cursor && <button className="v3-link" onClick={loadOlder}>Load older events to search more evidence</button>}
                <div style={{ color: C.muted, fontSize: 12.5 }}>Search matches SHA-256, filename, process, command line, IP, domain, user, detection name and ATT&amp;CK ID. Try a wider time range.</div>
                <div style={{ display: "flex", gap: 14 }}>
                  <button className="v3-link" data-testid="v3-search-empty-clear" onClick={() => { setDraft(""); upd({ q: null }); }}>Clear search</button>
                  <button className="v3-link" data-testid="v3-search-empty-widen" onClick={() => setView({ t0: now - 30 * DAY, t1: now })}>Search last 30 days</button></div></div>}
              {!q && !loading && !readError && data && !model.items.length && <div data-testid="v3-empty" style={{ position: "absolute", inset: "78px 0 0 0", display: "flex", flexDirection: "column",
                alignItems: "center", justifyContent: "center", gap: 10, background: C.panel, color: C.label, fontSize: 14, zIndex: 7 }}>
                <div data-testid="v3-empty-headline">{sourceSighting && !sourceSighting._missing && !sourceSighting._unreadable
                  ? `No timeline events are available for this period. The sensor recorded the ${
                      sourceSighting.activity === "CREATE" ? "file creation" : "activity"} shown below.`
                  : `No activity was recorded for this device in ${new Date(t0).toISOString().slice(0, 16).replace("T", " ")} – ${new Date(t1).toISOString().slice(0, 16).replace("T", " ")} UTC.`}</div>
                {!(sourceSighting && !sourceSighting._missing && !sourceSighting._unreadable) && (
                  <div style={{ color: C.muted, fontSize: 12.5 }}>The range was read successfully — this is an empty result, not a failed request.</div>
                )}
                {sourceSighting && !sourceSighting._missing && !sourceSighting._unreadable && (
                  <div data-testid="v3-source-sighting" data-raw-id={sourceSighting.raw_id}
                       style={{ maxWidth: 680, textAlign: "left", border: `1px solid ${C.line}`,
                                borderRadius: 10, padding: "12px 14px", background: C.bg || "transparent" }}>
                    <div style={{ fontSize: 10.5, letterSpacing: ".06em", textTransform: "uppercase",
                                  color: C.muted, marginBottom: 8 }}>
                      The sighting that sent you here is still evidence
                    </div>
                    <div style={{ fontSize: 13, lineHeight: 1.7 }}>
                      <div><b>{sourceSighting.activity === "CREATE" ? "File created" : sourceSighting.activity === "PROCESS_OBSERVED" ? "Process observed" : sourceSighting.activity}</b>{" "}
                        at <span className="mono">{sourceSighting.path}</span></div>
                      <div style={{ color: C.muted }}>
                        observed <span className="mono">{String(sourceSighting.observed_at).slice(0, 19).replace("T", " ")}Z</span>
                        {" · "}evidence id <span className="mono">{sourceSighting.raw_id}</span>
                        {sourceSighting.size != null ? ` · ${sourceSighting.size} bytes` : ""}
                      </div>
                    </div>
                    <div style={{ fontSize: 12.5, color: C.muted, marginTop: 10 }}>
                      File Trajectory reads authenticated RAW sensor events. This canvas reads
                      CANONICAL evidence. Both reads succeeded, so the difference is a
                      canonicalisation gap for this range — not a contradiction, and not an
                      absence of activity on the endpoint.
                    </div>
                    <Link to={`/edr/files?sha256=${encodeURIComponent(shaParam)}`}
                          data-testid="v3-source-sighting-back"
                          className="v3-link" style={{ display: "inline-block", marginTop: 10 }}>
                      Back to this file's sightings
                    </Link>
                  </div>
                )}
                {sourceSighting?._missing && (
                  <div data-testid="v3-source-sighting-missing" style={{ color: C.muted, fontSize: 12.5, maxWidth: 620 }}>
                    The sighting that sent you here (<span className="mono">{sightingId}</span>) could not be
                    re-read in this customer, so nothing about it is asserted here.
                  </div>
                )}
                <button className="v3-link" data-testid="v3-empty-widen" onClick={() => setView({ t0: now - 30 * DAY, t1: now })}>Look back 30 days</button></div>}
              {loading && (!data || olderRequest.current) && <div data-testid="v3-loading" style={{ position: "absolute", inset: 0, background: "rgba(16,18,22,.55)", display: "flex", alignItems: "center", justifyContent: "center", zIndex: 8 }}>
                <div style={{ width: 38, height: 38, borderRadius: 38, border: `3px solid ${C.line}`, borderTopColor: C.accent, animation: "v3spin .8s linear infinite" }} /></div>}
            </div>
            <div data-testid="v3-panel-divider" role="separator" aria-orientation="vertical" aria-label="Resize Activity panel" tabIndex={0}
              aria-valuemin={PANEL_MIN} aria-valuemax={panelMax()} aria-valuenow={panelW} onMouseDown={dragPanel}
              onKeyDown={(e) => { if (e.key === "ArrowLeft") setPanel(panelW + 16); if (e.key === "ArrowRight") setPanel(panelW - 16); }}
              style={{ cursor: "col-resize", background: C.line, opacity: 0.6, transition: "opacity .12s" }}
              onMouseEnter={(e) => { e.currentTarget.style.opacity = 1; }} onMouseLeave={(e) => { e.currentTarget.style.opacity = 0.6; }} />
            <div data-testid="v3-activity-panel" style={{ background: C.panel, minWidth: 0, overflow: "hidden" }}>
              <div style={{ height: 44, display: "flex", alignItems: "center", padding: "0 16px", fontWeight: 600, fontSize: 18, borderBottom: `1px solid ${C.line}` }}>{netSum ? "Network" : details && sel ? "Activity Details" : "Activity"}</div>
              <ActivityList items={shown} sel={sel} onSelect={(it) => select(it, true)} hidden={(details && !!sel) || netSum} height={gridH - 44} onOlder={requestOlder} onCtx={openMenu} />
              {netSum && <NetworkSummary model={model} height={gridH - 44} onBack={() => setNetSum(false)} onFilter={(v) => { upd({ q: v }); setNetSum(false); }} />}
              {!netSum && details && sel && <ActivityDetails it={sel} height={gridH - 44} onBack={() => { setDetails(false); setDeep(null); upd({ event: null }); }} onCopy={copy} onCtx={(e, file) => openMenu(e, sel, file)}
                model={model} computer={data?.computer} device={device} approvals={approvals[sel.ev.event_iid]} onSearch={(v) => upd({ q: v })} onJump={(x) => select(x, true)} range={view} />}
            </div>
          </div></div>
          <div data-testid="v3-status-bar" style={{ display: "flex", flexWrap: "wrap", alignItems: "center", gap: 12, padding: "7px 12px", fontSize: 12, color: C.muted, borderBottom: `1px solid ${C.line}` }}>
            {!perf && <button className="v3-btn" data-testid="v3-auto-refresh" aria-pressed={autoRefresh} onClick={() => {
              if (autoRefresh) pausePoll();
              setAutoRefresh(v => !v);
            }}>{autoRefresh ? "Pause updates" : "Resume updates"}</button>}
            {!perf && <span data-testid="v3-refresh-state">{!autoRefresh ? "Updates paused" : details ? "Updates paused while viewing details" : older.events.length ? "Updates paused while viewing older history" : readError ? "Updates unavailable — retry" : loading ? "Updating…" : "Auto-refresh every 10s"}{lastUpdated && ` · Last read ${new Date(lastUpdated).toLocaleTimeString()}`}</span>}
            {!perf && older.events.length > 0 && <button className="v3-btn" data-testid="v3-refresh-latest" onClick={() => { setOlder({ events: [], cursor: null }); setDetails(false); setDeep(null); upd({ event: null }); setNow(Date.now()); setRetry((n) => n + 1); }}>Latest in range</button>}
            <span data-testid="v3-loaded-count">{readError ? (readError.kind === "NO_CUSTOMER" ? "No customer selected" : readError.kind === "DENIED" ? "Access denied" : "Evidence unavailable") : loading ? "Loading evidence…" : <>{model.items.length} events loaded{older.cursor ? " · older evidence available" : ""}</>}</span>
            {olderError && <span role="alert" data-testid="v3-older-error">{olderError}</span>}
            {older.cursor && <button className="v3-btn" style={{ padding: "2px 10px", fontSize: 12 }} data-testid="v3-load-older" disabled={loading} onClick={loadOlder}>{olderError ? "Retry older events" : "Load older events"}</button>}
            <span style={{ flex: 1 }} />
            <span data-testid="v3-data-label" title={data?.e3_preview?.data_label}>{!data ? "No data read"
              : /REAL PRODUCTION EVIDENCE/.test(data?.e3_preview?.data_label || "") ? "Production evidence (read-only)"
              : /KUSHU/.test(data?.e3_preview?.data_label || "") ? "Production export (read-only)"
              : /FIXTURE/.test(data?.e3_preview?.data_label || "") ? "Fixture data"
              : /SYNTHETIC|PREVIEW/i.test(data?.e3_preview?.data_label || "") ? "Synthetic data" : "Data source not declared"}</span>
            <button className="v3-link" data-testid="v3-debug-toggle" style={{ fontSize: 12, color: C.muted }} onClick={(e) => { e.stopPropagation(); setDbg(!dbg); }}>Debug</button>
          </div>
        </div>
      </div>
      {hover?.x != null && (hover.it || hover.text) && <div data-testid="v3-tooltip" style={{ position: "fixed", left: hover.x + 14, top: hover.y + 14, zIndex: 95, pointerEvents: "none", background: C.tip,
        border: `1px solid ${C.line}`, borderRadius: 6, padding: "7px 10px", fontSize: 12.5, maxWidth: 420, boxShadow: "0 8px 24px rgba(0,0,0,.5)" }}>
        {hover.it ? <><b>{hover.it.kind.label}</b> · {hover.it.target?.label}<br /><span style={{ color: C.muted }}>{hover.it.actor ? `by ${hover.it.actor.label}` : "actor not observed"} · {iso(hover.it.ev.timestamp_instant_ms).slice(0, 19).replace("T", " ")} UTC</span>
          {hover.it.ev.e3_detection && <div style={{ color: C.red }}>{hover.it.ev.e3_detection.name}</div>}</> : hover.text}
      </div>}
      {menu && <ContextMenu menu={menu} onAction={onAction} canAnalyze={canAnalyze} />}
      {sandboxEnabled && reviewAllowed && <FileAnalysisDialog selection={analysis} onClose={closeAnalysis} onWorkspace={openWorkspace} />}
      {approval && <ApprovalDialog req={approval} onCancel={() => setApproval(null)} onConfirm={confirmApproval} />}
      {dbg && <Debug data={data} timing={timing.current} deep={deep} />}
    </div>
  );
}

