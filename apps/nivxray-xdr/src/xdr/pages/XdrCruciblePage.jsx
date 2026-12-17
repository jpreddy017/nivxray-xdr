import React from "react";
import XdrShell from "@/xdr/XdrShell";
import CruciblePivot from "@/xdr/components/CruciblePivot";

export default function XdrCruciblePage() {
  return (
    <XdrShell>
      <div style={{ maxWidth: 1120, padding: "18px 0" }}>
        <div style={{ color: "var(--cyan)", fontSize: 11, fontWeight: 700 }}>INTELLIGENCE</div>
        <h1 style={{ fontSize: 23, margin: "6px 0" }}>Crucible</h1>
        <p style={{ fontSize: 13, color: "var(--text-dim)", margin: "0 0 18px" }}>
          Check sandbox reports for one exact file. This lookup leaves incidents and endpoints unchanged.
        </p>
        <CruciblePivot mode="search" />
      </div>
    </XdrShell>
  );
}
