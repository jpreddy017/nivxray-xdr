/**
 * ForgotPasswordPage — request a reset link by email.
 *
 * The backend answers identically whether or not the address has an account,
 * so this screen must not imply that a match was found.
 */
import React, { useState } from "react";
import { Link } from "react-router-dom";
import api from "@/lib/api";
import { formatApiError } from "@/lib/errors";
import { card, field, label, primaryBtn, shell, title, muted } from "@/pages/authStyles";

import { PRODUCT_SCOPE } from "@/productScope";
import { useLocation } from "react-router-dom";

export default function ForgotPasswordPage() {
  const { pathname } = useLocation();
  const entry = PRODUCT_SCOPE === "edr" || pathname.startsWith("/edr/") ? "/edr" : "";
  const [email, setEmail] = useState("");
  const [busy, setBusy]   = useState(false);
  const [sent, setSent]   = useState(null);
  const [err, setErr]     = useState(null);

  const submit = async (e) => {
    e.preventDefault();
    setBusy(true); setErr(null);
    try {
      const r = await api.post("/auth/forgot-password", { email: email.trim() });
      setSent(r?.data?.message || "If that address has an account, a reset link is on its way.");
    } catch (e2) {
      setErr(formatApiError(e2, "Could not start the reset."));
    } finally { setBusy(false); }
  };

  return (
    <div style={shell}>
      <form onSubmit={submit} style={card} data-testid="forgot-password-form">
        <div style={title}>RESET YOUR PASSWORD</div>
        {sent ? (
          <>
            <div data-testid="forgot-password-sent" style={{ ...muted, color: "#5BD6A6" }}>
              {sent}
            </div>
            <div style={{ ...muted, marginTop: 14 }}>
              The link works once and expires in 30 minutes.
            </div>
          </>
        ) : (
          <>
            <div style={muted}>
              Enter your account address. If it has a recovery address on file, the
              link goes there.
            </div>
            <div style={{ height: 18 }} />
            <label style={label}>EMAIL</label>
            <input
              data-testid="forgot-password-email"
              type="email" value={email} required autoFocus
              onChange={(e) => setEmail(e.target.value)} style={field}
            />
            {err && (
              <div data-testid="forgot-password-error"
                   style={{ marginTop: 12, color: "#ff9494", fontSize: 12 }}>{err}</div>
            )}
            <button type="submit" data-testid="forgot-password-submit"
                    disabled={busy || !email.trim()} style={primaryBtn(!busy && !!email.trim())}>
              {busy ? "SENDING…" : "EMAIL ME A RESET LINK"}
            </button>
          </>
        )}
        <div style={{ ...muted, marginTop: 20 }}>
          <Link to={entry + "/login"} data-testid="back-to-login" style={{ color: "#9B7BF0" }}>
            Back to sign in
          </Link>
        </div>
      </form>
    </div>
  );
}
