/**
 * ForcedPasswordChange — blocking dialog shown when the backend answers
 * 428 `password_change_required`.
 *
 * Reached after an administrator resets the account: the session token is
 * valid but every authenticated route except POST /api/auth/change-password
 * refuses until a new password is set, so this cannot be dismissed.
 */
import React, { useState } from "react";
import api from "@/lib/api";
import { formatApiError } from "@/lib/errors";

const MIN_LEN = 12;

function rules(pw) {
  return {
    len:   pw.length >= MIN_LEN,
    upper: /[A-Z]/.test(pw),
    lower: /[a-z]/.test(pw),
    digit: /\d/.test(pw),
  };
}

const field = {
  width: "100%", padding: "10px 12px", marginTop: 6,
  background: "#0F1219", color: "#E6E8EC",
  border: "1px solid #2A2F3A", borderRadius: 6,
  fontFamily: "'IBM Plex Mono', monospace", fontSize: 13,
};
const label = {
  fontSize: 10, letterSpacing: "0.18em", color: "#7C8698",
  fontFamily: "'IBM Plex Mono', monospace",
};

export default function ForcedPasswordChange({ email, onChanged }) {
  const [cur, setCur]   = useState("");
  const [nxt, setNxt]   = useState("");
  const [cnf, setCnf]   = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr]   = useState(null);
  const [ok, setOk]     = useState(false);

  const r = rules(nxt);
  const unmet = [
    !r.len   && `at least ${MIN_LEN} characters`,
    !r.upper && "an uppercase letter",
    !r.lower && "a lowercase letter",
    !r.digit && "a digit",
  ].filter(Boolean);
  const canSubmit =
    cur.length > 0 && unmet.length === 0 && nxt === cnf && nxt !== cur && !busy;

  const submit = async (e) => {
    e.preventDefault();
    if (!canSubmit) return;
    setBusy(true); setErr(null);
    try {
      const resp = await api.post("/auth/change-password", {
        current_password: cur, new_password: nxt,
      });
      if (resp?.data?.access_token) {
        localStorage.setItem("nvx_token", resp.data.access_token);
      }
      setOk(true);
      setTimeout(() => onChanged?.(), 900);
    } catch (e2) {
      setErr(formatApiError(e2, "Password change failed."));
    } finally {
      setBusy(false);
    }
  };

  return (
    <div
      data-testid="forced-password-change"
      style={{
        position: "fixed", inset: 0, zIndex: 2000,
        background: "rgba(8,10,14,0.88)", backdropFilter: "blur(6px)",
        display: "flex", alignItems: "center", justifyContent: "center", padding: 20,
      }}
    >
      <form
        onSubmit={submit}
        style={{
          width: 420, background: "#12151C", border: "1px solid #2A2F3A",
          borderRadius: 10, padding: 24, boxShadow: "0 24px 60px rgba(0,0,0,0.55)",
        }}
      >
        <div
          data-testid="forced-password-title"
          style={{
            fontFamily: "'IBM Plex Mono', monospace", fontSize: 12,
            letterSpacing: "0.16em", color: "#9B7BF0", marginBottom: 6,
          }}
        >
          SET A NEW PASSWORD
        </div>
        <div style={{ fontSize: 12, color: "#7C8698", lineHeight: 1.6, marginBottom: 18 }}>
          The password for <strong style={{ color: "#E6E8EC" }}>{email}</strong> was
          reset by an administrator. Choose a new one to continue — nothing else
          is available until it is changed.
        </div>

        {ok ? (
          <div
            data-testid="forced-password-success"
            style={{ color: "#5BD6A6", fontSize: 13, padding: "18px 0", textAlign: "center" }}
          >
            Password updated. Signing you in…
          </div>
        ) : (
          <>
            <label style={label}>CURRENT (ONE-TIME) PASSWORD</label>
            <input
              data-testid="forced-current-password"
              type="password" value={cur} autoFocus
              onChange={(e) => setCur(e.target.value)} style={field}
            />
            <div style={{ height: 14 }} />
            <label style={label}>NEW PASSWORD</label>
            <input
              data-testid="forced-new-password"
              type="password" value={nxt}
              onChange={(e) => setNxt(e.target.value)} style={field}
            />
            <div style={{ height: 14 }} />
            <label style={label}>CONFIRM NEW PASSWORD</label>
            <input
              data-testid="forced-confirm-password"
              type="password" value={cnf}
              onChange={(e) => setCnf(e.target.value)} style={field}
            />

            {nxt && unmet.length > 0 && (
              <div
                data-testid="forced-password-rules"
                style={{ marginTop: 10, fontSize: 11, color: "#D6A856" }}
              >
                Needs {unmet.join(", ")}.
              </div>
            )}
            {nxt && cnf && nxt !== cnf && (
              <div
                data-testid="forced-password-mismatch"
                style={{ marginTop: 10, fontSize: 11, color: "#D6A856" }}
              >
                The two new passwords do not match.
              </div>
            )}
            {nxt && nxt === cur && (
              <div style={{ marginTop: 10, fontSize: 11, color: "#D6A856" }}>
                The new password must differ from the current one.
              </div>
            )}
            {err && (
              <div
                data-testid="forced-password-error"
                style={{ marginTop: 12, color: "#ff9494", fontSize: 12 }}
              >
                {err}
              </div>
            )}

            <button
              type="submit"
              data-testid="forced-password-submit"
              disabled={!canSubmit}
              style={{
                marginTop: 18, width: "100%", padding: "10px 12px",
                background: canSubmit ? "#2A2145" : "#1A1C24",
                color: canSubmit ? "#9B7BF0" : "#4A5160",
                border: `1px solid ${canSubmit ? "#9B7BF0" : "#2A2F3A"}`,
                borderRadius: 6, cursor: canSubmit ? "pointer" : "not-allowed",
                fontFamily: "'IBM Plex Mono', monospace", fontSize: 12,
                letterSpacing: "0.12em",
              }}
            >
              {busy ? "UPDATING…" : "SET PASSWORD"}
            </button>
          </>
        )}
      </form>
    </div>
  );
}
