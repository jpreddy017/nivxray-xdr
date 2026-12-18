import React from "react";
import { useNavigate } from "react-router-dom";
import { useAuth } from "@/lib/auth";
import { activeTenant, TENANT_BOUND_EVENT } from "@/lib/tenant";

export const sandboxEnabled = process.env.REACT_APP_PRODUCT_SCOPE === "edr" &&
  process.env.REACT_APP_EDR_EVIDENCE === true;

function subscribe(change) {
  window.addEventListener(TENANT_BOUND_EVENT, change);
  window.addEventListener("storage", change);
  return () => {
    window.removeEventListener(TENANT_BOUND_EVENT, change);
    window.removeEventListener("storage", change);
  };
}

export function useSandboxScope() {
  const { user, loading } = useAuth() || {};
  const tenant = React.useSyncExternalStore(subscribe, activeTenant, () => null);
  if (!sandboxEnabled || loading || !user?.email || user.disabled || user.must_change_password ||
      typeof tenant !== "string" || !/^[a-z0-9][a-z0-9_.-]{0,79}$/i.test(tenant) ||
      tenant.toLowerCase() === "default") return null;
  return { tenant, actor: user.email };
}

// The URL and history contain no file identifier. A single, short-lived
// in-memory handoff is usable only by the same customer and analyst.
let next = null;
export function initialPivot(id, scope) {
  return next && scope && next.id === id && next.tenant === scope.tenant &&
    next.actor === scope.actor && next.expires > Date.now() && activeTenant() === scope.tenant
    ? { sha256: next.sha256, source: next.source } : null;
}
export function initialDigest(id, scope) {
  return initialPivot(id, scope)?.sha256 || "";
}
export function clearPivot() { next = null; }

export function stagePivot(scope, digest, source = null) {
  if (!sandboxEnabled || !scope?.tenant || !scope.actor || scope.tenant !== activeTenant()) return null;
  if (typeof digest !== "string" || (digest !== "" && !/^[0-9a-f]{64}$/i.test(digest))) return null;
  const id = crypto.randomUUID();
  next = { ...scope, id, sha256: digest.toLowerCase(), source, expires: Date.now() + 30000 };
  setTimeout(() => { if (next?.id === id) clearPivot(); }, 30000);
  return { state: { sandboxPivot: id } };
}

export default function SandboxPivot({ digest, requireHash }) {
  const navigate = useNavigate();
  const scope = useSandboxScope();
  const sha256 = typeof digest === "string" && /^[0-9a-f]{64}$/i.test(digest) ? digest.toLowerCase() : "";
  if (!scope || (requireHash && !sha256)) return null;
  function open() {
    const handoff = stagePivot(scope, sha256);
    if (handoff) navigate("/edr/crucible/analysis", handoff);
  }
  return <button type="button" className="btn" onClick={open}
    title={sha256 ? "Review this SHA-256 in Crucible" : "Open the Crucible file analysis workspace"}>
    {sha256 ? "Review in Crucible" : "Open Crucible Sandbox"}
  </button>;
}
