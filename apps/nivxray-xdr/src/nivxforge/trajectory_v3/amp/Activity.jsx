import React, { useEffect, useLayoutEffect, useRef, useState } from "react";
import { Artifacts } from "./Artifacts";
import { GlyphIcon } from "./Glyphs";
import { cap, fmt, narrative } from "./model";
import { eventDigest } from "./fileDigest";
import { FileHash } from "./FileHash";
import { ACT_H, C } from "./theme";

const SEV = { HIGH: C.red, CRITICAL: C.red, MEDIUM: C.amber, LOW: C.accent };

export function ActivityList({ items, sel, onSelect, hidden, height, onCtx, onOlder }) {
  const ref = useRef(null);
  const [st, setSt] = useState(0);
  const previous = useRef(items);
  useLayoutEffect(() => {
    const b = ref.current, old = previous.current;
    previous.current = items;
    if (!b || !old.length || old === items) return;
    const index = Math.min(old.length - 1, Math.floor(b.scrollTop / ACT_H));
    const next = items.findIndex((it) => it.ev.event_iid === old[index].ev.event_iid);
    if (next >= 0) { b.scrollTop += (next - index) * ACT_H; setSt(b.scrollTop); }
  }, [items]);
  const idx = sel ? items.findIndex((it) => it.col === sel.col) : -1;
  useEffect(() => {
    const b = ref.current;
    if (!b || idx < 0 || hidden) return;
    const y = idx * ACT_H;
    if (y < b.scrollTop || y > b.scrollTop + b.clientHeight - ACT_H) b.scrollTop = Math.max(0, y - b.clientHeight / 2);
  }, [sel?.ev.event_iid, hidden]); // A prepended page changes idx, not the user's selection.
  const r0 = Math.max(0, Math.floor(st / ACT_H) - 5), r1 = r0 + Math.ceil(height / ACT_H) + 10;
  return (
    <div data-testid="v3-activity" ref={ref} className="v3-scroll" onScroll={(e) => {
      const top = e.currentTarget.scrollTop;
      setSt(top);
    }} onWheel={(e) => { if (!hidden && !e.ctrlKey && !e.metaKey && e.deltaY < 0 && e.currentTarget.scrollTop <= 80) onOlder?.(); }}
      style={{ overflowY: "auto", height, display: hidden ? "none" : "block", position: "relative" }}>
      <div style={{ height: items.length * ACT_H, position: "relative" }}>
        {items.slice(r0, r1).map((it, i) => {
          const on = sel?.col === it.col, d = it.ev.e3_detection, digest = eventDigest(it);
          const openFile = (e, file) => onCtx?.(e, it, file);
          return (
            <div key={it.col} data-testid={`v3-activity-row-${it.col}`} data-selected={on ? "1" : "0"} onClick={() => onSelect(it)}
              onContextMenu={(e) => { e.preventDefault(); onCtx?.(e, it); }}
              title={fmt(it.ev.timestamp_instant_ms)}
              style={{ position: "absolute", top: (r0 + i) * ACT_H, left: 0, right: 0, height: ACT_H, boxSizing: "border-box", display: "grid",
                gridTemplateColumns: "16px minmax(0,1fr) 24px minmax(0,1fr)", gap: 8, alignItems: "center", padding: "0 14px", fontSize: 15, cursor: "pointer",
                background: on ? C.sel : "transparent", borderBottom: `1px solid ${C.line}`, boxShadow: on ? `inset 3px 0 0 ${C.accent}` : "none", transition: "background-color .12s" }}>
              <span data-testid="dt-activity-row">{d && <svg width={13} height={12} viewBox="0 0 13 12"><path d="M6.5,0.5 L12.5,11.5 L0.5,11.5 Z" fill={SEV[d.severity] || C.amber} /></svg>}</span>
              <b data-testid="dt-activity-actor" title={it.actorImage || it.actor?.label || "Unknown"}
                style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap", color: C.text }}>
                {it.actor?.label || "Unknown"}
                {it.actorDigest && <FileHash digest={it.actorDigest} role="Process image" filename={it.actorImage}
                  onCtx={openFile} compact stacked testId="dt-actor-hash" />}</b>
              <GlyphIcon it={it} />
              <span data-testid="dt-activity-target" title={it.target?.path || it.target?.label}
                style={{ overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap", color: C.label }}>
                {it.target?.label}
                {digest && <FileHash digest={digest} role={it.targetIid ? "Executed image" : "File"} filename={it.target?.path}
                  onCtx={openFile} compact stacked testId="dt-target-hash" />}</span>
            </div>);
        })}
      </div>
    </div>
  );
}

const BRK = /([\\/=,;&?:|. -])/;
export const wrapText = (s) => String(s ?? "").split(BRK).map((p, i) => (i % 2 ? <React.Fragment key={i}>{p}<wbr /></React.Fragment> : p));

function Tok({ t, onCtx, it }) {
  if (typeof t === "string") return t;
  if (t.unk) return <span data-testid="v3-unknown-token" style={{ color: C.accent }}>{t.unk}</span>;
  if (t.det) return <span data-testid="v3-detection-name" style={{ color: C.red }}>{t.det}</span>;
  if (t.name) return <b data-testid="v3-narrative-name" title={t.full} style={{ color: C.label }}>{t.name}</b>;
  if (t.hash) return <FileHash digest={t.hash} role={t.role}
    filename={t.role === "Process image" ? it.actorImage : it.target?.path} onCtx={onCtx} compact />;
  return <span data-testid="v3-token" title={t.full} onClick={(e) => onCtx(e)} onContextMenu={(e) => { e.preventDefault(); onCtx(e); }}
    style={{ borderBottom: `1px dotted ${C.muted}`, cursor: "pointer", overflowWrap: "anywhere" }}>{wrapText(t.tok)}</span>;
}

const ago = (a, b) => (a && b ? `${Math.round((Date.parse(b) - a) / 1000)} s` : "not collected");

export function ActivityDetails({ it, onBack, onCtx, onCopy, height, model, computer, device, approvals, onSearch, onJump, range }) {
  const e = it.ev, d = e.e3_detection;
  const ev = [["Observation", e.observation_id], ["Event", e.event_iid], ["Process instance", e.process_iid], ["Parent instance", e.parent_process_iid], ["PID", e.pid],
    ["Causal state", it.causal === "PROVEN" ? "PROVEN — creation record names the parent instance" : it.causal === "CORRELATED" ? "CORRELATED — parent image only" : "UNRESOLVED — actor not observed"],
    ["Observed", fmt(e.timestamp_instant_ms)], ["Ingested", e.e3_ingested_at || "not collected"], ["Lateness", ago(e.timestamp_instant_ms, e.e3_ingested_at)],
    ["Timestamp basis", e.timestamp_basis], ["Provenance", e.provenance ? `${e.provenance.source || ""} ${e.provenance.origin || ""} ${e.provenance.canonical_event_id || ""}` : "not collected"],
    ["Detection", d ? `${d.name} · ${d.engine} · ${d.at} · is_verdict=${String(d.is_verdict)}` : "none recorded"],
    ["What we cannot tell you", "File SHA-256 where the sensor did not hash; the true creator under PPID spoofing; process end time; any verdict without an evidence-backed assessment."]];
  return (
    <div data-testid="v3-activity-details" className="v3-scroll" style={{ padding: "12px 16px", height, boxSizing: "border-box", overflowY: "auto", overflowX: "hidden", fontSize: 14, lineHeight: 1.6, animation: "v3in .15s ease-out" }}>
      <div style={{ display: "flex", alignItems: "center", gap: 8, marginBottom: 12 }}>
        <button data-testid="v3-details-back" onClick={onBack} style={{ background: "none", border: 0, color: C.accent, fontSize: 22, cursor: "pointer", lineHeight: 1 }}>‹</button>
        <span style={{ display: "flex", flexDirection: "column", lineHeight: 1.3 }}>
          <span data-testid="v3-details-time" title={`Local: ${fmt(e.timestamp_instant_ms, true)}`} style={{ color: C.muted, borderBottom: `1px dashed ${C.muted}`, alignSelf: "flex-start" }}>{fmt(e.timestamp_instant_ms)}</span>
          <span data-testid="dt-event-type-row" style={{ fontSize: 11.5, color: C.muted, display: "flex", gap: 6, alignItems: "center" }}>
            <span data-testid="dt-event-type">{d ? "Detected" : it.kind.label}</span>
            {it.flags.warn && <span title="Warning" style={{ color: C.amber, fontSize: 10 }}>▲</span>}{it.flags.cmd && <span title="Command line" style={{ fontSize: 10 }}>&gt;_</span>}</span>
        </span>
        <span style={{ flex: 1 }} />
        {d && <span data-testid="v3-severity" style={{ border: `1px solid ${SEV[d.severity] || C.amber}`, color: SEV[d.severity] || C.amber, borderRadius: 3, padding: "0 8px", fontSize: 12 }}>{cap(d.severity)}</span>}
        {!d && !e.findings?.length && <span data-testid="dt-assessment-badge" style={{ background: "#5f6670", color: "#fff", borderRadius: 2, padding: "1px 8px", fontSize: 11.5, fontWeight: 700 }}>
          {e.assessment_state === "EVALUATED_NO_DETECTION" ? "Unknown · evaluated, no detection" : "Unknown · not assessed"}</span>}
      </div>
      {!d && !e.findings?.length && <p data-testid="dt-no-detection-line" style={{ margin: "0 0 8px", color: C.muted, fontSize: 13 }}>
        No detection engine claimed this observation — it is telemetry reported by {e.detected_by?.[0]?.component || e.provenance?.source || "the collector"}. Absence of a detection is not a verdict of clean.</p>}
      <div data-testid="v3-narrative">{narrative(it).map((ln, i) => <p key={i} style={{ margin: "0 0 8px" }}>{ln.map((t, j) => <Tok key={j} t={t} onCtx={onCtx} it={it} />)}</p>)}</div>
      <Artifacts it={it} onCtx={onCtx} model={model} computer={computer} device={device} approvals={approvals} onCopy={onCopy} onSearch={onSearch} onJump={onJump} range={range} />
      <details data-testid="v3-evidence" style={{ marginTop: 12, color: C.muted, fontSize: 12.5 }}>
        <summary style={{ cursor: "pointer", color: C.text, fontWeight: 600, fontSize: 13.5 }}>Evidence &amp; provenance</summary>
        {ev.map(([k, v]) => <div key={k} style={{ display: "grid", gridTemplateColumns: "112px minmax(0,1fr)", gap: 8, padding: "2px 0" }}><span>{k}</span>
          <span style={{ color: C.text, overflowWrap: "anywhere" }}>{wrapText(v ?? "not collected")}</span></div>)}
      </details>
    </div>
  );
}

