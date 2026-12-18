/** ResetPasswordPage — consume the emailed single-use token. */
import React, { useState } from "react";
import { Link, useSearchParams, useNavigate } from "react-router-dom";
import api from "@/lib/api";
import { formatApiError } from "@/lib/errors";
import { card, field, label, primaryBtn, shell, title, muted } from "@/pages/authStyles";

const MIN_LEN = 12;

import { PRODUCT_SCOPE } from "@/productScope";
import { useLocation } from "react-router-dom";

export default function ResetPasswordPage() {
  const { pathname } = useLocation();
  const entry = PRODUCT_SCOPE === "edr" || pathname.startsWith("/edr/") ? "/edr" : "";
  const [params] = useSearchParams();
  const navigate = useNavigate();
  const token = params.get("token") || "";
  const [pw, setPw]   = useState("");
  const [cnf, setCnf] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr]   = useState(null);
  const [done, setDone] = useState(false);

  const unmet = [
    pw.length < MIN_LEN && `at least ${MIN_LEN} characters`,
    !/[A-Z]/.test(pw)   && "an uppercase letter",
    !/[a-z]/.test(pw)   && "a lowercase letter",
    !/\d/.test(pw)      && "a digit",
  ].filter(Boolean);
  const canSubmit = !!token && unmet.length === 0 && pw === cnf && !busy;

  const submit = async (e) => {
    e.preventDefault();
    if (!canSubmit) return;
    setBusy(true); setErr(null);
    try {
      await api.post("/auth/reset-password", { token, new_password: pw });
      setDone(true);
      setTimeout(() => navigate(entry + "/login", { replace: true }), 1800);
    } catch (e2) {
      setErr(formatApiError(e2, "Could not reset the password."));
    } finally { setBusy(false); }
  };

  if (!token) {
    return (
      <div style={shell}>
        <div style={card}>
          <div style={title}>RESET LINK INCOMPLETE</div>
          <div data-testid="reset-missing-token" style={muted}>
            This link is missing its token. Request a fresh one.
          </div>
          <div style={{ ...muted, marginTop: 18 }}>
            <Link to={entry + "/forgot-password"} style={{ color: "#9B7BF0" }}>Request a new link</Link>
          </div>
        </div>
      </div>
    );
  }

  return (
    <div style={shell}>
      <form onSubmit={submit} style={card} data-testid="reset-password-form">
        <div style={title}>CHOOSE A NEW PASSWORD</div>
        {done ? (
          <div data-testid="reset-password-success" style={{ ...muted, color: "#5BD6A6" }}>
            Password updated. Taking you to sign in…
          </div>
        ) : (
          <>
            <div style={muted}>This link can only be used once.</div>
            <div style={{ height: 18 }} />
            <label style={label}>NEW PASSWORD</label>
            <input data-testid="reset-new-password" type="password" value={pw} autoFocus
                   onChange={(e) => setPw(e.target.value)} style={field} />
            <div style={{ height: 14 }} />
            <label style={label}>CONFIRM NEW PASSWORD</label>
            <input data-testid="reset-confirm-password" type="password" value={cnf}
                   onChange={(e) => setCnf(e.target.value)} style={field} />
            {pw && unmet.length > 0 && (
              <div data-testid="reset-password-rules"
                   style={{ marginTop: 10, fontSize: 11, color: "#D6A856" }}>
                Needs {unmet.join(", ")}.
              </div>
            )}
            {pw && cnf && pw !== cnf && (
              <div data-testid="reset-password-mismatch"
                   style={{ marginTop: 10, fontSize: 11, color: "#D6A856" }}>
                The two passwords do not match.
              </div>
            )}
            {err && (
              <div data-testid="reset-password-error"
                   style={{ marginTop: 12, color: "#ff9494", fontSize: 12 }}>{err}</div>
            )}
            <button type="submit" data-testid="reset-password-submit"
                    disabled={!canSubmit} style={primaryBtn(canSubmit)}>
              {busy ? "UPDATING…" : "SET NEW PASSWORD"}
            </button>
          </>
        )}
      </form>
    </div>
  );
}
