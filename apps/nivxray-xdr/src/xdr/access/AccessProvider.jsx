/**
 * AccessProvider · the SPA's ONE authorization adapter.
 *
 * Owner directive §23/§24/§27:
 *   · navigation and in-page actions derive from EFFECTIVE PERMISSIONS,
 *     never from a hard-coded `role === "admin"` check;
 *   · hiding a control is UX, not security — the backend stays authoritative;
 *   · the frontend is never the authorization authority.
 *
 * Contract: `GET /api/xdr/rbac/me/effective` — a self-scoped projection of the
 * existing RBAC resolver. It returns `{permissions[], roles[], groups[],
 * scopes[], cross_tenant, basis}`.
 *
 * Three-valued logic, deliberately:
 *   can(p) === true   the contract says ALLOWED
 *   can(p) === false  the contract says NOT AUTHORIZED
 *   can(p) === null   the contract is UNAVAILABLE — we do not know
 *
 * `null` must never be silently coerced. A caller that hides a destination on
 * `null` would black out the console on a transient failure; a caller that
 * shows a dangerous control on `null` relies on the backend's 403. So:
 * navigation treats `null` as visible, mutating controls surface it as
 * "authorization unavailable", and the backend rejects regardless.
 */
import React, { createContext, useCallback, useContext, useEffect,
                useMemo, useRef, useState } from "react";
import api from "@/lib/api";
import { useAuth } from "@/lib/auth";

const Ctx = createContext(null);

/** Basis values that mean "resolved, and the answer is an empty set". */
const RESOLVED_BASES = new Set([
  "CROSS_TENANT_ADMIN_ROLE", "TENANT_SCOPED_RBAC_GRANT",
  "USER_NOT_PROVISIONED", "USER_DISABLED", "NO_TENANT_SCOPE",
]);

const PENDING = { loading: true, available: false, error: null, data: null };
const SIGNED_OUT = { loading: false, available: false, error: "unauthenticated", data: null };

export function AccessProvider({ children }) {
  const { user, loading, mustChangePassword } = useAuth();
  // An in-app sign-in doesn't remount this provider. Bind the result to the
  // exact /auth/me object so even a second login with the same email starts
  // without the previous session's permissions, before effects run.
  const account = !loading && !mustChangePassword && user?.email &&
    !user.disabled && !user.must_change_password ? user : null;
  const [result, setResult] = useState(null);
  const pending = useRef(null);
  const state = loading ? PENDING : !account ? SIGNED_OUT :
    result?.account === account ? result : PENDING;

  const load = useCallback(async () => {
    pending.current?.abort();
    const token = localStorage.getItem("nvx_token");
    if (!account || !token) {
      setResult({ ...SIGNED_OUT, account });
      return;
    }
    const request = new AbortController();
    pending.current = request;
    setResult(null);
    const publish = (next) => {
      if (request.signal.aborted) return;
      setResult({ account, ...(localStorage.getItem("nvx_token") === token ? next : SIGNED_OUT) });
    };
    try {
      const { data } = await api.get("/xdr/rbac/me/effective", { signal: request.signal });
      const d = data?.data || null;
      if (!d || !RESOLVED_BASES.has(d.basis) || !Array.isArray(d.permissions) ||
          (d.principal != null && d.principal !== account.email)) {
        publish({ ...SIGNED_OUT, error: "unavailable" });
        return;
      }
      publish({ loading: false, available: true, error: null, data: d });
    } catch (e) {
      publish({
        loading: false, available: false, data: null,
        error: e?.response?.data?.detail?.reason
            || e?.response?.status
            || e?.message || "unavailable",
      });
    }
  }, [account]);

  useEffect(() => {
    const invalidate = (e) => {
      if (e.key && !["nvx_token", "nvx_email"].includes(e.key)) return;
      pending.current?.abort();
      setResult({ ...SIGNED_OUT, account });
    };
    window.addEventListener("storage", invalidate);
    load();
    return () => {
      pending.current?.abort();
      window.removeEventListener("storage", invalidate);
    };
  }, [account, load]);

  const value = useMemo(() => {
    const perms = new Set(state.data?.permissions || []);
    const can = (perm) => {
      if (!state.available) return null;           // UNKNOWN — never a guess
      if (!perm) return true;
      return perms.has(perm);
    };
    /** true when EVERY listed permission is allowed; null if any is unknown. */
    const canAll = (list) => {
      const r = (list || []).map(can);
      if (r.some((x) => x === null)) return null;
      return r.every(Boolean);
    };
    /** true when ANY listed permission is allowed; null if unknown. */
    const canAny = (list) => {
      const r = (list || []).map(can);
      if (r.some((x) => x === true)) return true;
      if (r.some((x) => x === null)) return null;
      return false;
    };
    return {
      loading: state.loading,
      available: state.available,
      error: state.error,
      basis: state.data?.basis || null,
      note: state.data?.note || null,
      principal: state.data?.principal || null,
      tenant: state.data?.tenant || null,
      crossTenant: !!state.data?.cross_tenant,
      roles: state.data?.roles || [],
      groups: state.data?.groups || [],
      groupsConferAccess: state.data?.groups_confer_access ?? null,
      scopes: state.data?.scopes || [],
      permissions: state.data?.permissions || [],
      can, canAll, canAny, refresh: load,
    };
  }, [state, load]);

  return <Ctx.Provider value={value}>{children}</Ctx.Provider>;
}

export function useAccess() {
  return useContext(Ctx) || {
    loading: false, available: false, error: "provider-missing",
    basis: null, note: null, principal: null, tenant: null,
    crossTenant: false, roles: [], groups: [], scopes: [], permissions: [],
    can: () => null, canAll: () => null, canAny: () => null,
    refresh: () => {},
  };
}

export default AccessProvider;
