import React from "react";
import { sha256 } from "./fileDigest";
import { short } from "./model";
import { C } from "./theme";

export function FileHash({ digest, role = "File", filename, onCtx, compact, stacked, testId = "v3-hash-chip" }) {
  const hash = sha256(digest);
  if (!hash || !onCtx) return <span>{hash || "Invalid SHA-256"}</span>;
  const open = (event) => {
    event.preventDefault();
    event.stopPropagation();
    onCtx(event, { digest: hash, role, filename });
  };
  return <button type="button" className="v3-hashchip" data-testid={testId} aria-haspopup="dialog"
    aria-label={role + " SHA-256 " + hash + " · File actions"} title={hash + " · File actions"}
    onClick={open} onContextMenu={open}
    style={{ display: stacked ? "block" : "inline", fontFamily: "ui-monospace, Menlo, monospace",
      fontSize: stacked ? 11 : 12, fontWeight: 400, lineHeight: 1.5, overflow: "hidden", textOverflow: "ellipsis",
      background: "none", border: 0, padding: 0, color: C.accent, textAlign: "left",
      cursor: "pointer", overflowWrap: "anywhere", whiteSpace: compact ? "nowrap" : "normal", maxWidth: "100%" }}>
    <span style={{ borderBottom: "1px dotted currentColor" }}>{compact ? short(hash) : hash}</span>
    <span aria-hidden="true"> ▾</span>
  </button>;
}
