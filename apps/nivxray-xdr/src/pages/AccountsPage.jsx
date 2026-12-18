/**
 * AccountsPage — admin visibility over accounts, with a password reset that
 * does not require knowing the account's current password.
 */
import React, { useEffect, useState } from "react";
import api from "@/lib/api";
import { useAuth } from "@/lib/auth";
import { Link } from "react-router-dom";
import { HOME_PATH } from "@/productScope";
import { formatApiError } from "@/lib/errors";

const MIN_LEN = 12;
const mono = { fontFamily: "'IBM Plex Mono', monospace" };
const cell = { padding: "10px 12px", borderBottom: "1px solid #1E222B", fontSize: 13 };

export default function AccountsPage() {
  const { user } = useAuth();
  // The API also requires admin. Avoid requesting the account directory
  // before this session has established the same role.
  return (
    <main style={{ minHeight: "100vh", background: "#0F1219", color: "#e2e8f0", padding: 24 }}>
      <Link to={HOME_PATH} style={{ color: "#93c5fd" }}>Back to console</Link>
      {user?.role === "admin"
        ? <Directory key={user.email} />
        : <p role="alert">Account management requires administrator access.</p>}
    </main>
  );
}

function Directory() {
  const [data, setData]       = useState(null);
  const [err, setErr]         = useState(null);
  const [target, setTarget]   = useState(null);
  const [pw, setPw]           = useState("");
  const [busy, setBusy]       = useState(false);
  const [notice, setNotice]   = useState(null);
  const [query, setQuery]     = useState("");

  const load = () =>
    api.get("/admin/accounts")
      .then((r) => { setData(r.data); setErr(null); })
      .catch((e) => setErr(formatApiError(e, "Could not load accounts.")));

  useEffect(() => { load(); }, []);

  const unmet = [
    pw.length < MIN_LEN && `at least ${MIN_LEN} characters`,
    !/[A-Z]/.test(pw)   && "an uppercase letter",
    !/[a-z]/.test(pw)   && "a lowercase letter",
    !/\d/.test(pw)      && "a digit",
  ].filter(Boolean);

  const doReset = async () => {
    if (!target || unmet.length || busy) return;
    setBusy(true); setErr(null);
    try {
      const r = await api.post("/admin/accounts/reset-password",
                               { email: target, new_password: pw });
      setNotice(r?.data?.message || "Password reset.");
      setTarget(null); setPw("");
      load();
    } catch (e) {
      setErr(formatApiError(e, "Reset failed."));
    } finally { setBusy(false); }
  };

  const rows = (data?.accounts || []).filter(
    (a) => !query || a.email.toLowerCase().includes(query.toLowerCase()),
  );

  return (
    <div style={{ padding: 24 }} data-testid="accounts-page">
      <div style={{ ...mono, fontSize: 18, color: "#E6E8EC", marginBottom: 4 }}>Accounts</div>
      <div style={{ fontSize: 12, color: "#7C8698", marginBottom: 18 }}>
        {data ? `${data.total} account${data.total === 1 ? "" : "s"}` : "loading …"}
        {" · email, role and tenant"}
      </div>

      {notice && (
        <div data-testid="accounts-notice"
             style={{ marginBottom: 14, padding: "8px 10px", fontSize: 12, color: "#5BD6A6",
                      border: "1px solid #2F6B55", background: "rgba(91,214,166,0.08)" }}>
          {notice}
        </div>
      )}
      {err && (
        <div data-testid="accounts-error"
             style={{ marginBottom: 14, padding: "8px 10px", fontSize: 12, color: "#ff9494",
                      border: "1px solid #6B2F2F", background: "rgba(255,148,148,0.08)" }}>
          {err}
        </div>
      )}

      <input
        data-testid="accounts-search"
        placeholder="Filter by email…"
        value={query}
        onChange={(e) => setQuery(e.target.value)}
        style={{ ...mono, width: 320, padding: "8px 10px", marginBottom: 14, fontSize: 12,
                 background: "#0F1219", color: "#E6E8EC", border: "1px solid #2A2F3A",
                 borderRadius: 6 }}
      />

      <table style={{ width: "100%", borderCollapse: "collapse", background: "#12151C",
                      border: "1px solid #1E222B" }}>
        <thead>
          <tr style={{ ...mono, fontSize: 10, letterSpacing: "0.16em", color: "#7C8698" }}>
            <th style={{ ...cell, textAlign: "left" }}>EMAIL</th>
            <th style={{ ...cell, textAlign: "left" }}>ROLE</th>
            <th style={{ ...cell, textAlign: "left" }}>TENANT</th>
            <th style={{ ...cell, textAlign: "right" }}>PASSWORD</th>
          </tr>
        </thead>
        <tbody>
          {rows.map((a) => (
            <tr key={a.email} data-testid={`account-row-${a.email}`}>
              <td style={{ ...cell, ...mono, color: "#E6E8EC" }}>
                {a.email}
                {a.must_change_password && (
                  <span style={{ marginLeft: 8, fontSize: 10, color: "#D6A856" }}>
                    must change
                  </span>
                )}
              </td>
              <td style={{ ...cell, color: a.role === "admin" ? "#9B7BF0" : "#A8B0BE" }}>
                {a.role}
              </td>
              <td style={{ ...cell, ...mono, color: "#7C8698" }}>{a.tenant_id || "—"}</td>
              <td style={{ ...cell, textAlign: "right" }}>
                <button
                  data-testid={`reset-btn-${a.email}`}
                  onClick={() => { setTarget(a.email); setPw(""); setNotice(null); }}
                  style={{ ...mono, fontSize: 11, padding: "5px 10px", cursor: "pointer",
                           background: "#1A1C24", color: "#9B7BF0",
                           border: "1px solid #2A2F3A", borderRadius: 5 }}
                >
                  RESET
                </button>
              </td>
            </tr>
          ))}
        </tbody>
      </table>

      {target && (
        <div
          data-testid="account-reset-dialog"
          style={{ position: "fixed", inset: 0, zIndex: 1000, display: "flex",
                   alignItems: "center", justifyContent: "center",
                   background: "rgba(8,10,14,0.85)" }}
        >
          <div style={{ width: 420, background: "#12151C", border: "1px solid #2A2F3A",
                        borderRadius: 10, padding: 24 }}>
            <div style={{ ...mono, fontSize: 12, letterSpacing: "0.14em", color: "#9B7BF0" }}>
              RESET PASSWORD
            </div>
            <div style={{ fontSize: 12, color: "#7C8698", margin: "10px 0 16px", lineHeight: 1.6 }}>
              Set a one-time password for <strong style={{ color: "#E6E8EC" }}>{target}</strong>.
              They must replace it at next sign-in. You do not need their current password.
            </div>
            <input
              data-testid="account-reset-password"
              type="password" value={pw} autoFocus placeholder="New password"
              onChange={(e) => setPw(e.target.value)}
              style={{ ...mono, width: "100%", padding: "10px 12px", fontSize: 13,
                       background: "#0F1219", color: "#E6E8EC",
                       border: "1px solid #2A2F3A", borderRadius: 6 }}
            />
            {pw && unmet.length > 0 && (
              <div data-testid="account-reset-rules"
                   style={{ marginTop: 10, fontSize: 11, color: "#D6A856" }}>
                Needs {unmet.join(", ")}.
              </div>
            )}
            <div style={{ display: "flex", gap: 10, marginTop: 18 }}>
              <button
                data-testid="account-reset-confirm"
                disabled={unmet.length > 0 || busy}
                onClick={doReset}
                style={{ ...mono, flex: 1, padding: "9px 12px", fontSize: 12,
                         cursor: unmet.length ? "not-allowed" : "pointer",
                         background: unmet.length ? "#1A1C24" : "#2A2145",
                         color: unmet.length ? "#4A5160" : "#9B7BF0",
                         border: `1px solid ${unmet.length ? "#2A2F3A" : "#9B7BF0"}`,
                         borderRadius: 6 }}
              >
                {busy ? "APPLYING…" : "SET ONE-TIME PASSWORD"}
              </button>
              <button
                data-testid="account-reset-cancel"
                onClick={() => { setTarget(null); setPw(""); }}
                style={{ ...mono, padding: "9px 14px", fontSize: 12, cursor: "pointer",
                         background: "#15181F", color: "#7C8698",
                         border: "1px solid #2A2F3A", borderRadius: 6 }}
              >
                CANCEL
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
