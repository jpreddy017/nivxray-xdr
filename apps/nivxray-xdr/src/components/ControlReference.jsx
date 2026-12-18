import React from "react";
import api from "@/lib/api";
import { activeTenant, TENANT_HEADER } from "@/lib/tenant";

const hash = s => typeof s === "string" && /^[a-f0-9]{64}$/.test(s);
const time = s => typeof s === "string" && /(?:Z|\+00:00)$/.test(s) && Number.isFinite(Date.parse(s));
const utc = s => new Date(s).toISOString().replace("T"," ").slice(0,19) + " UTC";
const id = s => typeof s === "string" && /^[a-f0-9]{32}$/.test(s);
const invalid = <p role="alert">The endpoint and report could not be matched. Review the original query.</p>;

export function ControlReference({control,tenant,sha256,query,device}) {
  if (!control) return null;
  const { observation:o, analysis:a } = control;
  if (!o || !tenant || tenant !== o.tenant_id || !hash(o.sha256) ||
      (sha256 && sha256 !== o.sha256) || (query && query !== o.command_id) ||
      (device && device !== o.endpoint_id) || !/^ep_[a-f0-9]{20}$/.test(o.endpoint_id) ||
      !/^cmd_[a-f0-9]{20}$/.test(o.command_id) || !/^obs_[a-f0-9]{24}$/.test(o.observation_id) ||
      o.bytes !== 67 || !time(o.observed_at) || !time(o.received_at)) return invalid;
  const p = a?.report;
  if (a && (!p || p.reused !== true || p.enforcement !== "DISABLED" ||
      p.sha256 !== o.sha256 || p.verdict !== "INCONCLUSIVE" || p.clamav !== "NO_FINDINGS" ||
      !Number.isSafeInteger(p.daily) || p.daily < 1 || !Number.isSafeInteger(p.completed_at) ||
      p.completed_at <= 0 || p.completed_at * 1000 > Date.parse(o.received_at) ||
      !id(p.job_id) || !id(p.submission_id) || !id(a.workflow_id) || !time(a.linked_at) ||
      ![p.policy_sha256,p.report_sha256,a.observation_sha256,a.export_sha256,a.receipt_sha256].every(hash))) return invalid;
  return <section aria-label="Endpoint file evidence" style={{borderTop:"1px solid var(--border, #77889955)",marginTop:14,paddingTop:14,overflowWrap:"anywhere",fontSize:13,lineHeight:1.6}}>
    <strong>Endpoint file evidence</strong> · Approved text control · Audit only
    <p style={{margin:"4px 0"}}>Observed {utc(o.observed_at)} on <code>{o.endpoint_id}</code></p>
    <div>File SHA-256 · <code>{o.sha256}</code></div>
    {a ? <>
      <p style={{margin:"10px 0 4px"}}><strong>Crucible · Cached static report</strong> · Inconclusive</p>
      <div>Original analysis {utc(p.completed_at * 1000)} · ClamAV daily {p.daily} reported no findings.</div>
      <div>Signed report reference linked {utc(a.linked_at)}. No new scan ran.</div>
    </> : <p role="status">The endpoint reported a hash. No signed report is linked yet.</p>}
    <details style={{marginTop:8}}>
      <summary style={{cursor:"pointer"}}>Evidence identifiers</summary>
      {[["Live Query",o.command_id],["Observation",o.observation_id],...(a ? [
        ["Crucible workflow",a.workflow_id],["Crucible job",p.job_id],
        ["Report SHA-256",p.report_sha256],["JSON export SHA-256",a.export_sha256],
        ["Station receipt SHA-256",a.receipt_sha256]]:[])].map(([k,v])=>
        <div key={k}>{k} · <code>{v}</code></div>)}
    </details>
  </section>;
}

// Read after the portal has verified evidence permissions. The signed station
// reference has its own lifetime and is independent of the fresh receipt cache.
export function ObservationLookup({tenant,sha256}) {
  const [data,set] = React.useState(null);
  React.useEffect(()=>{
    if (!tenant || !hash(sha256)) return;
    const ctrl=new AbortController();
    const fail=()=>{if (!ctrl.signal.aborted) set({error:true});};
    api.get("/edr/response/windows-file-control", {
      params:{sha256},headers:{[TENANT_HEADER]:tenant},signal:ctrl.signal,timeout:8000
    }).then(reply=>{
      if (ctrl.signal.aborted) return;
      const selected=activeTenant();
      if (reply?.status!==200 || (selected && selected!==tenant) || !Object.hasOwn(reply.data,"control")) return fail();
      set(reply.data.control);
    }).catch(fail);
    return ()=>ctrl.abort();
  },[tenant,sha256]);
  if (data?.error) return <p role="status">The endpoint evidence lookup is unavailable.</p>;
  return <ControlReference control={data} tenant={tenant} sha256={sha256}/>;
}
