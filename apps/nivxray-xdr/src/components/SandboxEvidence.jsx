import React from "react";
import { FileCheck, FileSearch, RefreshCw, Clock3, ShieldAlert } from "lucide-react";
import api from "@/lib/api";
import { useAuth } from "@/lib/auth";
import { activeTenant, TENANT_HEADER } from "@/lib/tenant";
import "./SandboxEvidence.css";

const messages = {
  checking: "Checking your evidence permissions and the signed report index…",
  outside_policy: "This file is outside the current submission policy. No file was transferred.",
  denied: "This session cannot review evidence for the selected customer.",
  unavailable: "This customer has no connected private analysis station.",
  error: "The evidence service could not verify this lookup. Try again or check the investigation service.",
  expired: "The review window has closed. Refresh to check for current evidence.",
  waiting: "No current signed report for this file. A report may still be pending or its review window may have expired.",
  eligible: "This file matches the approved text control. Request a static analysis from the private station.",
  requested: "Waiting for the private station operator to approve the file and run the static analysis.",
  sending: "Requesting private analysis…",
};
const instructions = {
  analysis:"Apply a SHA-256 above to check the analysis policy and look up a signed report.",
  submissions:"Apply a SHA-256 to check a recent request. The private station retains the submission history.",
  reports:"Choose a file hash to retrieve its verified report reference and scanner coverage.",
  installers:"Choose an installer hash to review available evidence. Windows execution is disabled.",
  prevalence:"Check a SHA-256 above to compare the endpoint count with the available analysis.",
  retrospective:"Automatic reclassification alerts are unavailable. The original assessment is preserved.",
};
const validHash = x => typeof x === "string" && /^[a-f0-9]{64}$/.test(x);
const stamp = s => new Date(s*1000).toISOString().replace("T"," ").replace(".000Z"," UTC");
const valid = (d, tenant, hash) => {
  if (d?.schema!=="nivx.crucible.handoff.v1" || d.tenant!==tenant || d.sha256!==hash ||
      d.enforcement!=="DISABLED") return false;
  if (d.state==="requested") return Number.isSafeInteger(d.requested_at) &&
    d.expires_at===d.requested_at+600 && d.expires_at*1000>Date.now();
  if (["eligible","outside_policy","waiting","unavailable"].includes(d.state)) return true;
  const p=d.report;
  return d.state==="verified" && p?.tenant===tenant && p.sha256===hash &&
    p.schema==="nivx.crucible.static.receipt.v1" && p.verdict==="INCONCLUSIVE" &&
    ((p.clamav==="NO_FINDINGS" && Number.isSafeInteger(p.daily) && p.daily>0) ||
      (p.clamav==="DATABASE_STALE" && p.daily===null)) &&
    /^[0-9a-f]{32}$/.test(p.job_id) && validHash(p.report_sha256) &&
    [p.completed_at,p.issued_at,p.expires_at].every(Number.isSafeInteger) &&
    p.completed_at>0 && p.completed_at<=p.issued_at+30 && p.issued_at*1000<=Date.now()+30000 &&
    p.expires_at===p.issued_at+600 && p.expires_at*1000>Date.now();
};
function Receipt({report:p}) {
  const stale=p.clamav==="DATABASE_STALE";
  return <div className="cr-review__receipt">
    <div><strong>Inconclusive</strong> · {stale?"Partial static analysis":"Static analysis only"}</div>
    <p>{stale?"ClamAV could not scan this file because the signature database was stale.":
      "ClamAV reported no findings with daily database "+p.daily+". This does not establish that the file is safe."}</p>
    <dl>
      <dt>Report SHA-256</dt><dd><code>{p.report_sha256}</code></dd>
      <dt>Crucible job</dt><dd><code>{p.job_id}</code></dd>
      <dt>Analysis recorded</dt><dd>{stamp(p.completed_at)}</dd>
      <dt>Review until</dt><dd>{stamp(p.expires_at)}</dd>
    </dl>
    <p>Use the job ID in the private Crucible workspace for the full report. This review creates no incident and changes no endpoint policy.</p>
  </div>;
}
function Review({tenant,hash,view,external}) {
  const [data,set]=React.useState({state:"checking"});
  const pending=React.useRef(null), timer=React.useRef(null), revoked=React.useRef(false);
  const read=React.useCallback(async (send=false)=>{
    if (revoked.current || pending.current) return;
    clearTimeout(timer.current);
    const ctrl=new AbortController();
    pending.current=ctrl;
    set({state:send?"sending":"checking"});
    try {
      const opts={baseURL:"/api",signal:ctrl.signal,timeout:12500,
        headers:{[TENANT_HEADER]:tenant, "X-NivX-SHA256":hash}};
      const path="/crucible-evidence";
      const reply=await (send?api.post(path,{action:"request"},opts):api.get(path,opts));
      if (ctrl.signal.aborted || revoked.current) return;
      const sel=activeTenant();
      if (reply.status!==200 || ((!external || sel) && sel!==tenant) || !valid(reply.data,tenant,hash))
        return set({state:"error"});
      const d=reply.data;
      set(d);
      const until=d.report?.expires_at || d.expires_at;
      timer.current=setTimeout(()=>set({state:"expired"}),until?Math.max(0,Math.min(90000,until*1000-Date.now())):90000);
    } catch(err) {
      if (!ctrl.signal.aborted) set({state:[401,403].includes(err?.response?.status)?"denied":"error"});
    } finally { if(pending.current===ctrl) pending.current=null; }
  },[tenant,hash,external]);
  React.useEffect(()=>{
    revoked.current=false;
    function reset(){
      revoked.current=true;
      pending.current?.abort(); pending.current=null;
      clearTimeout(timer.current);
    }
    function invalidate(evt){
      if(evt.type==="storage" && evt.key && !["nvx_tenant","nvx_token","nvx_email"].includes(evt.key)) return;
      reset(); set({state:"denied"});
    }
    const events=["storage","pagehide","nvx-tenant-bound"];
    events.forEach(name=>window.addEventListener(name,invalidate));
    read();
    return ()=>{reset();events.forEach(name=>window.removeEventListener(name,invalidate));};
  },[read]);
  const busy=["checking","sending"].includes(data.state);
  const Icon=data.state==="verified"?FileCheck:data.state==="requested"?Clock3:
    ["denied","error"].includes(data.state)?ShieldAlert:FileSearch;
  return <section className="cr-review" data-state={data.state} aria-label="Private analysis">
    <div className="cr-review__line"><Icon size={18} aria-hidden="true"/>
      <strong>{data.state==="verified"?"Verified Crucible receipt":"Private static analysis"}</strong>
      <button type="button" onClick={()=>read()} disabled={busy || revoked.current}>
        <RefreshCw size={14} aria-hidden="true"/> Refresh status</button>
    </div>
    <div role="status" aria-live="polite">
      {data.state==="verified"?<Receipt report={data.report}/>:<p>{messages[data.state]}</p>}
      {data.state==="requested" && <p>Requested {stamp(data.requested_at)} · Expires {stamp(data.expires_at)}. Refresh after the station completes.</p>}
    </div>
    {data.state==="eligible" && view==="analysis" && !external &&
      <button type="button" className="cr-review__request" onClick={()=>read(true)}>Request static analysis</button>}
    {view==="retrospective" && <p>{instructions.retrospective}</p>}
    <small>Audit only · No file upload to the console · No endpoint response</small>
  </section>;
}
export default function SandboxEvidence({customer,sha256,view}) {
  const session=useAuth();
  const tenant=customer||activeTenant();
  if (!session?.user?.email || session.loading || session.user.disabled || session.user.must_change_password ||
    !/^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,79}$/.test(tenant||"") || /^default$/i.test(tenant))
    return <p role="status">Select an authorized customer to review evidence.</p>;
  if(!validHash(sha256)) return <section className="cr-review">
    <div className="cr-review__line"><FileSearch size={18} aria-hidden="true"/><strong>Private static analysis</strong></div>
    <p>{instructions[view]}</p>
    <small>Approval is limited to a harmless text control. Files remain in the private workspace.</small>
  </section>;
  return <Review key={JSON.stringify([tenant,session.user.email,sha256])}
    tenant={tenant} hash={sha256} view={view} external={!!customer}/>;
}
