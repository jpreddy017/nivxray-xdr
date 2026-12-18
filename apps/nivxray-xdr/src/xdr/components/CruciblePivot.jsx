import React, { useContext, useState } from "react";
import { Link, useLocation } from "react-router-dom";
import { useAuth } from "@/lib/auth";
import { activeTenant } from "@/lib/tenant";
import { useAccess } from "@/xdr/access/AccessProvider";
import SandboxEvidence from "@/components/SandboxEvidence";
import { CrucibleScope } from "./CrucibleScope";

const valid = value => typeof value === "string" && /^[0-9a-f]{64}$/i.test(value);
const muted = { color: "var(--text-dim)", fontSize: 12, margin: "6px 0" };
const panel = { border: "1px solid var(--border)", borderRadius: 6, marginBottom: 14,
                padding: 14, minWidth: 0, overflowWrap: "anywhere", fontSize: 13 };
const field = { padding: "9px 10px", minWidth: 0, width: "100%", boxSizing: "border-box",
                fontFamily: "var(--mono)", fontSize: 12, borderRadius: 4 };

// A report checksum, label, file name or URL cannot identify the submitted bytes.
export function incidentDigests(iocs) {
  const hashes = new Set();
  for (const key of ["sha256", "hash", "hashes", "file", "files"]) {
    const entries = Array.isArray(iocs?.[key]) ? iocs[key] : [iocs?.[key]];
    for (const entry of entries) {
      const value = typeof entry === "object" ? entry?.sha256 :
                    (key === "file" || key === "files" ? null : entry);
      if (valid(value)) hashes.add(value.toLowerCase());
    }
  }
  return [...hashes];
}

function Review({ mode, tenant, hashes }) {
  const [input, setInput] = useState(hashes[0] || "");
  const [selected, setSelected] = useState("");
  const hash = input.trim().toLowerCase();
  const ready = valid(hash) && (mode === "search" || hashes.includes(hash));
  const edit = event => { setSelected(""); setInput(event.target.value); };
  return (
    <>
      <div style={muted}>Customer · <strong>{tenant}</strong></div>
      {mode === "file" && <p style={muted}>The trajectory search key alone does not confirm an endpoint sighting.</p>}
      {mode === "incident" && <p style={muted}>A matching file hash does not establish a case link or change the incident verdict.</p>}
      <form style={{ display: "flex", flexWrap: "wrap", alignItems: "end", gap: 10, marginTop: 10 }}
            onSubmit={event => { event.preventDefault(); if (ready) setSelected(hash); }}>
        <label style={{ flex: "1 1 380px", minWidth: 0 }}>
          <span style={{ display: "block", marginBottom: 6, fontWeight: 600 }}>File SHA-256</span>
          {mode === "incident" && hashes.length > 1 ? (
            <select value={input} style={field} onChange={edit}>
              {hashes.map(value => <option key={value} value={value}>{value}</option>)}
            </select>
          ) : (
            <input type="text" value={input} style={field} readOnly={mode !== "search"}
                   onChange={edit} autoComplete="off" spellCheck={false}
                   aria-invalid={Boolean(input && !ready)}
                   placeholder="Enter all 64 hexadecimal characters" />
          )}
        </label>
        <button type="submit" disabled={!ready} style={{ padding: "9px 16px", fontWeight: 600 }}>
          Review reports
        </button>
      </form>
      {input && !ready && <div role="status" style={muted}>Enter exactly 64 hexadecimal characters.</div>}
      {selected && selected === hash && ready &&
        <div style={{ marginTop: 15 }}>
          <SandboxEvidence key={selected} customer={tenant} sha256={selected} view="reports" />
        </div>}
    </>
  );
}

export default function CruciblePivot({ mode, incident, digest }) {
  const scope = useContext(CrucibleScope);
  const { user, loading } = useAuth();
  const access = useAccess();
  const location = useLocation();
  const tenant = scope?.tenant;
  const active = activeTenant();
  const grantMatches = access.principal === user?.email &&
    ((access.basis === "TENANT_SCOPED_RBAC_GRANT" && !access.crossTenant && access.tenant === tenant) ||
     (access.basis === "CROSS_TENANT_ADMIN_ROLE" && access.crossTenant));
  const authorized = !loading && !!user?.email && user.email === scope?.email && grantMatches &&
    access.can("intel.read") === true && typeof tenant === "string" &&
    /^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$/.test(tenant) && !/^default$/i.test(tenant) &&
    (!active || active === tenant);
  const bound = mode === "incident"
    ? !!incident?.id && scope?.incidentId === incident.id && incident.tenant === tenant &&
      incident.provenance_is_real === true
    : !scope?.incidentId && (mode === "search" || mode === "file");
  const hashes = !authorized || !bound ? [] : mode === "incident" ? incidentDigests(incident.iocs)
    : mode === "file" && valid(digest) ? [digest.toLowerCase()] : [];
  return (
    <section style={panel} aria-label="Crucible file review" data-testid="xdr-crucible-pivot">
      <h2 style={{ margin: 0, fontSize: 15 }}>{mode === "search" ? "Report lookup" : "Crucible reports"}</h2>
      {loading || access.loading ? (
        <p style={muted} role="status">Checking intelligence permissions…</p>
      ) : !access.available ? (
        <p style={muted} role="status">Intelligence permissions could not be verified. Reload this page to check your session.</p>
      ) : access.can("intel.read") !== true ? (
        <p style={muted} role="status">Your account lacks permission to read intelligence.</p>
      ) : !authorized ? (
        <p style={muted} role="status">Review requires intelligence access and a single authorized customer. Check the scope selector.</p>
      ) : !bound ? (
        <p style={muted}>Review requires a verified incident in the current customer scope.</p>
      ) : mode !== "search" && !hashes.length ? (
        <p style={muted}>No exact file SHA-256 is available here.{" "}
          <Link style={{ color: "var(--cyan)" }} to="/xdr/intelligence/crucible">Open Crucible</Link>
        </p>
      ) : (
        <Review key={JSON.stringify([location.key, tenant, user.email, scope.incidentId, mode, hashes])}
                mode={mode} tenant={tenant} hashes={hashes} />
      )}
    </section>
  );
}
