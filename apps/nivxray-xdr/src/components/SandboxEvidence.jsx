import React from "react";
import { FileCheck, FileSearch, RefreshCw, Clock3, ShieldAlert } from "lucide-react";
import api from "@/lib/api";
import { useAuth } from "@/lib/auth";
import { activeTenant, TENANT_HEADER } from "@/lib/tenant";
import "./SandboxEvidence.css";
import { ObservationLookup, freshControlHash } from "./ControlReference";

const messages = {
  checking: "Checking your evidence permissions and the signed report index…",
  outside_policy: "This file is outside the current submission policy. No file was transferred.",
  denied: "This session cannot review evidence for the selected customer.",
  unavailable: "This customer has no connected private analysis station.",
  error: "The evidence service could not verify this lookup. Try again or check the investigation service.",
  refresh_required: "Details are hidden after 90 seconds. Refresh status to recheck permissions and show any current evidence.",
  receipt_expired: "The ten-minute receipt window ended. Refresh status to check for current evidence. Earlier reports may still be available in the private Crucible workspace.",
  request_expired: "The ten-minute request window ended. Refresh status to check for a receipt. The request timeout does not tell us whether analysis ran.",
  waiting: "No active receipt for an on-demand scan. Earlier reports linked to a device appear separately under Endpoint file evidence.",
  eligible: "This text control is eligible for an on-demand scan. Earlier reports linked to a device appear separately under Endpoint file evidence.",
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
const DISPLAY_MS=90000;
const exact = (obj, keys) => obj && typeof obj==="object" && !Array.isArray(obj) &&
  Object.keys(obj).length===keys.length && keys.every(key=>Object.hasOwn(obj,key));
const handoff=["schema","tenant","sha256","state","enforcement"];
const receipt=["schema","tenant","sha256","job_id","report_sha256","verdict","clamav","daily",
  "completed_at","issued_at","expires_at"];
// A valid response may cross its deadline in flight. Never display the expired body.
const valid = (d, tenant, hash, now) => {
  if (d?.schema!=="nivx.crucible.handoff.v1" || d.tenant!==tenant || d.sha256!==hash ||
      d.enforcement!=="DISABLED") return false;
  if (d.state==="requested") return exact(d,[...handoff,"requested_at","expires_at"]) &&
    Number.isSafeInteger(d.requested_at) && d.requested_at>0 && d.requested_at<=now+30 &&
    Number.isSafeInteger(d.expires_at) && d.expires_at===d.requested_at+600;
  if (["eligible","outside_policy","waiting","unavailable"].includes(d.state)) return exact(d,handoff);
  const p=d.report;
  return d.state==="verified" && exact(d,[...handoff,"report"]) && exact(p,receipt) &&
    p.tenant===tenant && p.sha256===hash &&
    p.schema==="nivx.crucible.static.receipt.v1" && p.verdict==="INCONCLUSIVE" &&
    ((p.clamav==="NO_FINDINGS" && Number.isSafeInteger(p.daily) && p.daily>0 && p.daily<2**31) ||
      (p.clamav==="DATABASE_STALE" && p.daily===null)) &&
    typeof p.job_id==="string" && /^[0-9a-f]{32}$/.test(p.job_id) && validHash(p.report_sha256) &&
    [p.completed_at,p.issued_at,p.expires_at].every(Number.isSafeInteger) &&
    p.completed_at>0 && p.completed_at<=p.issued_at && p.issued_at-p.completed_at<=900 &&
    p.issued_at<=now+30 && p.expires_at===p.issued_at+600;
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
      <dt>Receipt expires</dt><dd>{stamp(p.expires_at)}</dd>
    </dl>
    <p>Use the job ID in the private Crucible workspace for the full report. This review creates no incident and changes no endpoint policy.</p>
  </div>;
}
function Review({tenant,hash,view,external}) {
  const [data,set]=React.useState({state:"checking"});
  const pending=React.useRef(null), windowLimit=React.useRef(null), revoked=React.useRef(false);
  const clearLimit=React.useCallback(()=>{
    clearTimeout(windowLimit.current?.timer);
    windowLimit.current=null;
  },[]);
  // Keep only deadlines and a reason in the timer. A suspended tab must recheck
  // time on wake, even if its timeout was throttled. Neither path makes a request.
  const expire=React.useCallback((limit)=>{
    if (limit!==windowLimit.current || revoked.current) return;
    clearLimit();
    set({state:limit.reason});
  },[clearLimit]);
  const checkLimit=React.useCallback(()=>{
    const limit=windowLimit.current;
    if (!limit || revoked.current) return false;
    const elapsed=Date.now()>=limit.wall || performance.now()>=limit.monotonic;
    if (elapsed) expire(limit);
    return !elapsed;
  },[expire]);
  const read=React.useCallback(async (send=false)=>{
    if (revoked.current || pending.current || (send && !checkLimit())) return;
    clearLimit();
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
      const at=Date.now();
      if (reply.status!==200 || ((!external || sel) && sel!==tenant) ||
          !valid(reply.data,tenant,hash,Math.floor(at/1000)))
        return set({state:"error"});
      const d=reply.data;
      const remaining=(d.report?.expires_at ?? d.expires_at ?? Infinity)*1000-at;
      const reason=remaining>DISPLAY_MS?"refresh_required":
        d.state==="verified"?"receipt_expired":"request_expired";
      if (remaining<=0) return set({state:reason});
      const delay=Math.min(DISPLAY_MS,remaining);
      const limit={wall:at+delay,monotonic:performance.now()+delay,reason};
      windowLimit.current=limit;
      limit.timer=setTimeout(expire,delay,limit);
      set(d);
    } catch(err) {
      if (!ctrl.signal.aborted) set({state:[401,403].includes(err?.response?.status)?"denied":"error"});
    } finally { if(pending.current===ctrl) pending.current=null; }
  },[tenant,hash,external,checkLimit,clearLimit,expire]);
  React.useEffect(()=>{
    revoked.current=false;
    function reset(){
      revoked.current=true;
      pending.current?.abort(); pending.current=null;
      clearLimit();
    }
    function invalidate(evt){
      if(evt.type==="storage" && evt.key && !["nvx_tenant","nvx_token","nvx_email"].includes(evt.key)) return;
      reset(); set({state:"denied"});
    }
    const events=["storage","pagehide","nvx-tenant-bound"];
    events.forEach(name=>window.addEventListener(name,invalidate));
    document.addEventListener("visibilitychange",checkLimit);
    window.addEventListener("focus",checkLimit);
    read();
    return ()=>{
      reset();events.forEach(name=>window.removeEventListener(name,invalidate));
      document.removeEventListener("visibilitychange",checkLimit);
      window.removeEventListener("focus",checkLimit);
    };
  },[read,clearLimit,checkLimit]);
  const busy=["checking","sending"].includes(data.state);
  const automatic=hash===freshControlHash;
  const readOnlyControl=automatic && data.state==="outside_policy";
  const Icon=data.state==="verified"?FileCheck:data.state==="requested"?Clock3:
    ["denied","error"].includes(data.state)?ShieldAlert:FileSearch;
  return <section className="cr-review" data-state={data.state} aria-label="Private analysis">
    <div className="cr-review__line"><Icon size={18} aria-hidden="true"/>
      <strong>{readOnlyControl ? "Endpoint static analysis" : data.state==="verified"?"Verified Crucible receipt":"On-demand static analysis"}</strong>
      <button type="button" onClick={()=>read()} disabled={busy || revoked.current}>
        <RefreshCw size={14} aria-hidden="true"/> Refresh status</button>
    </div>
    <div role="status" aria-live="polite">
      {readOnlyControl ? <p>This control is reserved for the endpoint sensor. On-demand submission is disabled.</p> :
        data.state==="verified"?<Receipt report={data.report}/>:<p>{messages[data.state]}</p>}
      {data.state==="requested" && <p>Requested {stamp(data.requested_at)} · Expires {stamp(data.expires_at)}. Refresh after the station completes.</p>}
    </div>
    {!automatic && data.state==="eligible" && view==="analysis" && !external &&
      <button type="button" className="cr-review__request" onClick={()=>read(true)}>Request static analysis</button>}
    {view==="retrospective" && <p>{instructions.retrospective}</p>}
    {(readOnlyControl || ["eligible","waiting","requested","verified"].includes(data.state)) &&
      <ObservationLookup key={tenant+hash} tenant={tenant} sha256={hash}/>}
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
