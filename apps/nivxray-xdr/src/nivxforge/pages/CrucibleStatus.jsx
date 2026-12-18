import React from "react";
import { History, Loader2, ShieldCheck, ShieldOff, TriangleAlert } from "lucide-react";
import api from "@/lib/api";
import { useAuth } from "@/lib/auth";
import { activeTenant, TENANT_BOUND_EVENT, TENANT_HEADER } from "@/lib/tenant";
import "./CrucibleStatus.css";

const PATH = "/integrations/crucible-edr/summary";
const CUSTOMER = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,79}$/;
const COUNTS = [["reports", "Static reports"], ["observations", "File observations"], ["cases", "Cases"]];
const KEYS = ["cases", "enforcement", "observations", "reports", "schema", "scope", "simulated", "tenant"];
const STATES = {
  checking: [Loader2, "Checking access", "Reading the current customer’s case permissions."],
  unavailable: [ShieldOff, "Case totals unavailable", "Individual file reports are checked separately."],
  access: [ShieldOff, "Access restricted", "Your session needs access to this customer’s cases."],
  customer: [ShieldOff, "Customer unverified", "Refresh the dashboard to confirm the active customer."],
  error: [TriangleAlert, "Couldn’t load summary", "Use Refresh to check again."],
  invalid: [TriangleAlert, "Unverified response", "The response failed validation. Counts are hidden."],
  expired: [History, "Snapshot expired", "Use Refresh to check current access and counts."],
  available: [ShieldCheck, "Evidence available"],
  empty: [ShieldCheck, "No linked evidence"],
};

function subscribe(change) {
  window.addEventListener(TENANT_BOUND_EVENT, change);
  window.addEventListener("storage", change);
  return () => {
    window.removeEventListener(TENANT_BOUND_EVENT, change);
    window.removeEventListener("storage", change);
  };
}

function valid(data, tenant) {
  return data?.schema === "nivxforge.crucible.summary.v1" &&
    Object.keys(data).sort().join("|") === KEYS.join("|") &&
    data.tenant === tenant && data.simulated === false &&
    data.scope === "authorized_cases" && data.enforcement === "DISABLED" &&
    COUNTS.every(([key]) => Number.isSafeInteger(data[key]) && data[key] >= 0);
}

function refused(status) {
  if (status === 401 || status === 403) return "access";
  if (status === 404 || status === 503) return "unavailable";
  return "error";
}

function Status({ state, counts }) {
  const [Icon, label, message] = STATES[state];
  return (
    <div className="nvf-crucible" role="status" aria-atomic="true"
         data-testid="crucible-status" data-state={state}>
      <div className="nvf-crucible__label">
        <Icon size={15} aria-hidden="true" />
        <strong>{label}</strong>
      </div>
      {counts ? <>
        <dl>{COUNTS.map(([field, title]) => (
          <div key={field}><dt>{title}</dt><dd>{counts[field].toLocaleString()}</dd></div>
        ))}</dl>
        <p>Current snapshot of cases you can access, independent of the date filter.</p>
      </> : <p>{message}</p>}
      <small>Audit only · No endpoint actions</small>
    </div>
  );
}

function CustomerSnapshot({ tenant }) {
  const [view, setView] = React.useState({ state: "checking" });
  React.useEffect(() => {
    const controller = new AbortController();
    const { signal } = controller;
    let expiry;
    function clear() {
      controller.abort();
      clearTimeout(expiry);
      setView({ state: "expired" });
    }
    function sessionChanged(event) {
      if (!event.key || event.key === "nvx_token" || event.key === "nvx_email") clear();
    }
    window.addEventListener("storage", sessionChanged);
    window.addEventListener("pagehide", clear);
    async function read() {
      try {
        // Bind the verified selection before the asynchronous bearer interceptor runs.
        const { status, data } = await api.get(PATH, {
          headers: { [TENANT_HEADER]: tenant }, signal, timeout: 8000,
        });
        if (signal.aborted || activeTenant() !== tenant) return;
        if (status !== 200) return setView({ state: refused(status) });
        if (!valid(data, tenant)) return setView({ state: "invalid" });
        const state = data.reports || data.observations ? "available" : "empty";
        setView({ state, counts: data });
        expiry = setTimeout(clear, 90000);
      } catch (error) {
        if (!signal.aborted) setView({ state: refused(error?.response?.status) });
      }
    }
    read();
    return () => {
      controller.abort();
      clearTimeout(expiry);
      window.removeEventListener("storage", sessionChanged);
      window.removeEventListener("pagehide", clear);
    };
  }, [tenant]);
  return <Status {...view} />;
}

export default function CrucibleStatus({ customer, busy, failed }) {
  const session = useAuth();
  const selected = React.useSyncExternalStore(subscribe, activeTenant, () => null);
  if (busy || session?.loading) return <Status state="checking" />;
  if (!session?.user?.email || session.user.disabled || session.user.must_change_password)
    return <Status state="access" />;
  if (failed || typeof customer !== "string" || !CUSTOMER.test(customer)
      || customer.toLowerCase() === "default" || selected !== customer)
    return <Status state="customer" />;
  return <CustomerSnapshot key={JSON.stringify([customer, session.user.email])} tenant={customer} />;
}
