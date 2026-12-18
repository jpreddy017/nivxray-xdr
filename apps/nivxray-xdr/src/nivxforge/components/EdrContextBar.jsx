// EDR-owned display only. Customer authority remains with the console and server.
// Legacy test IDs are retained for existing consumers; no XDR API requests.
import React from "react";
import { Link, useLocation, useSearchParams } from "react-router-dom";
import { ChevronRight } from "lucide-react";
import { activeTenant } from "@/lib/tenant";
const TRAILS = [  [/^\/edr\/computers\/add/, ["NivXForge EDR", "Computers", "Add device"]],
  [/^\/edr\/computers\/[^/]+\/trajectory/,
   ["NivXForge EDR", "Computers", "Device", "Trajectory"]],
  [/^\/edr\/computers\/[^/]+\/commands/,
   ["NivXForge EDR", "Computers", "Device", "Command Intelligence"]],
  [/^\/edr\/computers\/[^/]+/, ["NivXForge EDR", "Computers", "Device"]],
  [/^\/edr\/computers/, ["NivXForge EDR", "Computers"]],
  [/^\/edr\/management\/downloads/,
   ["NivXForge EDR", "Management", "Downloads"]],
  [/^\/edr\/events/, ["NivXForge EDR", "Events"]],
  [/^\/edr\/policies/, ["NivXForge EDR", "Policies"]],
  [/^\/edr\/audit/, ["NivXForge EDR", "Audit"]],
  [/^\/edr\/detections/, ["NivXForge EDR", "Detections"]],
  [/^\/edr\/process-tree/, ["NivXForge EDR", "Process Tree"]],
  [/^\/edr\/campaign-story/, ["NivXForge EDR", "Campaign Story"]],
  [/^\/edr\/device-trajectory/, ["NivXForge EDR", "Device Trajectory"]],
  [/^\/edr\/crucible/, ["NivXForge EDR", "Crucible Sandbox"]],
  [/^\/edr\/files/, ["NivXForge EDR", "Files"]],
  [/^\/edr\/network/, ["NivXForge EDR", "Network"]],
  [/^\/edr\/hunting/, ["NivXForge EDR", "Threat Hunting"]],
  [/^\/edr\/forensics/, ["NivXForge EDR", "Forensics"]],
  [/^\/edr\/live-query/, ["NivXForge EDR", "Live Query"]],
  [/^\/edr\/response/, ["NivXForge EDR", "Response"]],
  [/^\/edr\/trajectory/, ["NivXForge EDR", "Device Trajectory (legacy)"]],
  [/^\/edr/, ["NivXForge EDR"]],
];
const Chip = ({ k, v, testid, tone }) => (
  <span data-testid={testid}
        style={{ display: "inline-flex", gap: 6, alignItems: "baseline",
                 border: "1px solid var(--border)", borderRadius: 3,
                 padding: "2px 7px", fontSize: 10,
                 background: "var(--panel)",
                 color: tone || "var(--text)" }}>
    <span style={{ fontSize: 8.6, letterSpacing: .7, color: "var(--muted)",
                   textTransform: "uppercase" }}>{k}</span>
    <span className="mono" style={{ maxWidth: 260, overflow: "hidden",
                                    textOverflow: "ellipsis",
                                    whiteSpace: "nowrap" }}>{v}</span>
  </span>
);

export default function EdrContextBar() {
 const { pathname } = useLocation();
 const [params] = useSearchParams();
 if (!pathname.startsWith("/edr")) return null;
 const trail = ((TRAILS.find(([re]) => re.test(pathname)) || [null, []])[1]).filter(s => s !== "NivXForge EDR");
 const selected = activeTenant();
 const device = [params.get("device"), params.get("endpoint_id")].find(id => id && id !== "__listed__");
 const incident = params.get("incident_id") || params.get("incident");
 const raw = params.get("raw_event_id") || params.get("canonical_event_id");
 const proc = params.get("process_iid");
 return <div data-testid="xdr-context-bar" data-plane="NIVXFORGE_EDR"
  data-customer={selected || ""} data-customer-basis={selected ? "OPERATOR_SELECTED_TENANT" : ""}
  data-device={device || ""} data-incident={incident || ""}
  style={{display:"flex",alignItems:"center",gap:8,flexWrap:"wrap",padding:"6px 14px",borderBottom:"1px solid var(--border)",background:"var(--bg-soft, var(--panel))"}}>
  <nav data-testid="xdr-breadcrumbs" style={{display:"flex",alignItems:"center",gap:4,fontSize:10.6,color:"var(--muted)"}}>
   <Link to="/edr" data-testid="edr-breadcrumb-root" style={{color:"var(--muted)",textDecoration:"none"}}>NivXForge EDR</Link>
   {trail.map((seg,i)=><span key={seg} style={{display:"flex",alignItems:"center",gap:4}}><ChevronRight size={10} style={{opacity:.5}}/><span data-testid={"xdr-crumb-"+i} style={{color:i===trail.length-1?"var(--text)":"var(--muted)"}}>{seg}</span></span>)}
  </nav>
  <span style={{flex:1}}/>
  {device && <Chip k="Endpoint" v={device} testid="xdr-ctx-endpoint"/>}
  {incident && <Chip k="Incident" v={incident} testid="xdr-ctx-incident" tone="var(--cyan)"/>}
  {raw && <Chip k="Evidence" v={raw} testid="xdr-ctx-evidence"/>}
  {proc && <Chip k="Process" v={proc} testid="xdr-ctx-process"/>}
 </div>;
}
