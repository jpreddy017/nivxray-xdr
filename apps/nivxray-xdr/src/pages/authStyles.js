/** Shared visual tokens for the standalone auth screens. */
export const shell = {
  minHeight: "100vh", display: "flex", alignItems: "center",
  justifyContent: "center", background: "#0A0C11", padding: 20,
};

export const card = {
  width: 420, background: "#12151C", border: "1px solid #2A2F3A",
  borderRadius: 10, padding: 26,
};

export const title = {
  fontFamily: "'IBM Plex Mono', monospace", fontSize: 12,
  letterSpacing: "0.16em", color: "#9B7BF0", marginBottom: 10,
};

export const muted = { fontSize: 12, color: "#7C8698", lineHeight: 1.6 };

export const label = {
  fontSize: 10, letterSpacing: "0.18em", color: "#7C8698",
  fontFamily: "'IBM Plex Mono', monospace",
};

export const field = {
  width: "100%", padding: "10px 12px", marginTop: 6,
  background: "#0F1219", color: "#E6E8EC",
  border: "1px solid #2A2F3A", borderRadius: 6,
  fontFamily: "'IBM Plex Mono', monospace", fontSize: 13,
};

export const primaryBtn = (enabled) => ({
  marginTop: 18, width: "100%", padding: "10px 12px",
  background: enabled ? "#2A2145" : "#1A1C24",
  color: enabled ? "#9B7BF0" : "#4A5160",
  border: `1px solid ${enabled ? "#9B7BF0" : "#2A2F3A"}`,
  borderRadius: 6, cursor: enabled ? "pointer" : "not-allowed",
  fontFamily: "'IBM Plex Mono', monospace", fontSize: 12, letterSpacing: "0.12em",
});
