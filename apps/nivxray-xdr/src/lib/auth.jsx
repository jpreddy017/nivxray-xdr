/**
 * NivXRay XDR standalone auth context.
 *
 * Reuses the existing `POST /api/auth/login` endpoint.  Token is
 * kept in `localStorage["nvx_token"]` — the SAME key the base
 * NivXRay app uses — so a user signed into either app is signed
 * into both on the same origin without any handshake between the
 * bundles.  We never re-implement login server-side.
 */
import React, { createContext, useContext, useEffect, useState } from "react";
import api from "@/lib/api";
import { resetServerTenant } from "@/lib/tenant";

const AuthCtx = createContext(null);

export function AuthProvider({ children }) {
  const [user, setUser]       = useState(null);
  const [loading, setLoading] = useState(true);
  // 428 password_change_required: the token is valid but the account is
  // gated after an administrator reset. This is NOT a failed session, so
  // the token must be kept rather than cleared.
  const [mustChangePassword, setMustChangePassword] = useState(false);

  const resolveSession = async (fallbackEmail) => {
    try {
      const r = await api.get("/auth/me");
      setUser(r.data);
      setMustChangePassword(false);
      return r.data;
    } catch (e) {
      if (e?.response?.status === 428) {
        const email = fallbackEmail || localStorage.getItem("nvx_email") || "";
        setUser(email ? { email } : null);
        setMustChangePassword(true);
        return null;
      }
      throw e;
    }
  };

  useEffect(() => {
    const token = localStorage.getItem("nvx_token");
    if (!token) { setLoading(false); return; }
    resolveSession()
      .catch(() => {
        localStorage.removeItem("nvx_token");
        localStorage.removeItem("nvx_email");
        setUser(null);
      })
      .finally(() => setLoading(false));
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const login = async (email, password) => {
    const r = await api.post("/auth/login", { email, password });
    resetServerTenant();
    localStorage.setItem("nvx_token", r.data.access_token);
    localStorage.setItem("nvx_email", r.data.email);
    await resolveSession(r.data.email);
  };

  const logout = () => {
    resetServerTenant();
    localStorage.removeItem("nvx_token");
    localStorage.removeItem("nvx_email");
    setUser(null);
    setMustChangePassword(false);
    window.location.href = "/login";
  };

  return (
    <AuthCtx.Provider
      value={{ user, loading, login, logout, mustChangePassword, resolveSession }}
    >
      {children}
    </AuthCtx.Provider>
  );
}

export const useAuth = () => useContext(AuthCtx);
