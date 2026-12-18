// @vitest-environment jsdom
import React from "react";
import {cleanup, render, screen} from "@testing-library/react";
import {afterEach, expect, it, vi} from "vitest";
import {ControlReference, ObservationLookup, freshControlHash} from "./ControlReference";
import api from "@/lib/api";
import SandboxEvidence from "./SandboxEvidence";
vi.mock("@/lib/auth",()=>({useAuth:()=>({user:{email:"analyst@example.invalid"}})}));
vi.mock("@/lib/api",()=>({default:{get:vi.fn()}}));
vi.mock("@/lib/tenant",()=>({activeTenant:()=>"lab", TENANT_HEADER:"X-Tenant-Id"}));
const file="a".repeat(64), ref="f".repeat(64);
const observation={tenant_id:"lab",sha256:file,bytes:67,observation_id:"obs_"+"1".repeat(24),
  endpoint_id:"ep_"+"2".repeat(20),command_id:"cmd_"+"3".repeat(20),
  observed_at:"2026-12-18T14:10:00Z",received_at:"2026-12-18T14:10:02Z"};
const report={job_id:"b".repeat(32),submission_id:"c".repeat(32),policy_sha256:ref,report_sha256:ref,
  sha256:file,reused:true,clamav:"NO_FINDINGS",daily:28214,verdict:"INCONCLUSIVE",
  completed_at:1797588453,enforcement:"DISABLED"};
const analysis={report,receipt_sha256:ref,workflow_id:"d".repeat(32),export_sha256:ref,
  observation_sha256:ref,linked_at:"2026-12-18T14:11:00Z"};
afterEach(()=>{cleanup();vi.clearAllMocks()});

const autoObs={...observation,trigger:"file_observed",event_id:"evt_"+"2".repeat(20),
  sensor_version:"0.6.1-windows+fresh1",sha256:freshControlHash};
delete autoObs.command_id;
const autoReport={...report,reused:false,sha256:freshControlHash,report_sha256:"1".repeat(64),
  policy_sha256:"e7a2d0797c8d255df9b68cdc540019204bb12dcc0a408ed9a354f947c20886c4",
  completed_at:Math.floor(Date.parse(observation.received_at)/1000)+20};
const autoControl={observation:autoObs,analysis:{...analysis,report:autoReport}};
const automaticLookup={status:200,data:{schema:"nivx.crucible.handoff.v1",tenant:"lab",
  state:"outside_policy",sha256:freshControlHash,enforcement:"DISABLED"}};

it("shows the signed fresh report through the authenticated endpoint lookup without a Live Query",async()=>{
  api.get.mockResolvedValueOnce(automaticLookup).mockResolvedValueOnce({status:200,data:{control:autoControl}});
  render(<SandboxEvidence customer="lab" sha256={freshControlHash} view="reports"/>);
  expect(await screen.findByText(/Fresh static report/)).toBeTruthy();
  expect(screen.getByText(/Automatic file observation/)).toBeTruthy();
  expect(screen.getByText(autoObs.event_id)).toBeTruthy();
  expect(screen.getByText(autoReport.report_sha256)).toBeTruthy();
  expect(screen.getByText(/No endpoint action was taken/)).toBeTruthy();
  expect(screen.queryByText(/No new scan ran|Live Query|Cached static report|Request static analysis/)).toBeNull();
  expect(api.get.mock.calls.map(row=>row[0])).toEqual(["/crucible-evidence","/edr/response/windows-file-control"]);
  expect(api.get.mock.calls[1][1].params).toEqual({sha256:freshControlHash});
});

it.each(["unavailable","denied","error"])("does not show the endpoint record after %s", async state=>{
  const reply={...automaticLookup,data:{...automaticLookup.data,state}};
  if(state==="denied")api.get.mockRejectedValueOnce({response:{status:403}});
  else api.get.mockResolvedValueOnce(reply);
  render(<SandboxEvidence customer="lab" sha256={freshControlHash} view="reports"/>);
  expect(await screen.findByText(/cannot review|could not verify|no connected/)).toBeTruthy();
  expect(api.get).toHaveBeenCalledTimes(1);
});

it("shows no evidence when a fresh trigger has not arrived", async()=>{
  api.get.mockResolvedValueOnce(automaticLookup).mockResolvedValueOnce({status:200,data:{control:null}});
  render(<SandboxEvidence customer="lab" sha256={freshControlHash} view="reports"/>);
  expect(await screen.findByText(/No matching endpoint observation/)).toBeTruthy();
  expect(screen.queryByText(/Fresh static report|Cached static report/)).toBeNull();
});

it.each([{reused:true},{enforcement:"ALLOW"},{completed_at:1},{completed_at:4000000000},
  {policy_sha256:ref},{daily:28213},{verdict:"SAFE"}])("rejects invalid fresh reports %o",fields=>{
  render(<ControlReference tenant="lab" control={{observation:autoObs,analysis:{...analysis,report:{...autoReport,...fields}}}}/>);
  expect(screen.getByRole("alert")).toBeTruthy();
  expect(screen.queryByText(/Fresh static report/)).toBeNull();
});
it.each([{trigger:"query"},{sensor_version:"legacy"},{command_id:observation.command_id},{event_id:"bad"}])(
  "rejects mismatched automatic metadata %o",fields=>{
    render(<ControlReference tenant="lab" control={{...autoControl,observation:{...autoObs,...fields}}}/>);
    expect(screen.getByRole("alert")).toBeTruthy();
  });
it("retrieves the scoped signed reference separately from a fresh report",async()=>{
  api.get.mockResolvedValueOnce({status:200,data:{control:{observation,analysis}}});
  render(<ObservationLookup tenant="lab" sha256={file}/>);
  expect(await screen.findByText(/Cached static report/)).toBeTruthy();
  expect(screen.getByText(/No new scan ran/)).toBeTruthy();
  expect(screen.getByText(observation.observation_id)).toBeTruthy();
  expect(api.get.mock.calls[0][1].headers["X-Tenant-Id"]).toBe("lab");
});
it.each([{tenant:"other"},{device:"bad"},{sha256:ref},{query:"different"}])("refuses mismatch %o",other=>{
  render(<ControlReference tenant="lab" control={{observation,analysis}} {...other}/>);
  expect(screen.getByRole("alert")).toBeTruthy();
  expect(screen.queryByText(/Cached static report/)).toBeNull();
});
it("keeps an unlinked endpoint observation separate",()=>{
  render(<ControlReference tenant="lab" control={{observation}}/>);
  expect(screen.getByRole("status").textContent).toMatch(/No signed report/);
});
it("rejects a fabricated disposition",()=>{
  render(<ControlReference tenant="lab" control={{observation,analysis:{...analysis,report:{...report,verdict:"SAFE"}}}}/>);
  expect(screen.getByRole("alert")).toBeTruthy();
});

it.each(["eligible","waiting"])("shows the retained signed reference separately from the on-demand state %s", async state=>{
  api.get.mockResolvedValueOnce({status:200,data:{schema:"nivx.crucible.handoff.v1",tenant:"lab",
    state,sha256:file,enforcement:"DISABLED"}}).mockResolvedValueOnce({status:200,data:{control:{observation,analysis}}});
  render(<SandboxEvidence customer="lab" sha256={file} view="reports"/>);
  expect(await screen.findByText(/Signed report reference linked/)).toBeTruthy();
  expect(screen.getByText("On-demand static analysis")).toBeTruthy();
  expect(screen.queryByText(/No current signed receipt/)).toBeNull();
  expect(screen.queryByText("Verified Crucible receipt")).toBeNull();
  expect(screen.getByText(/JSON export SHA-256/)).toBeTruthy();
  expect(screen.queryByText("Request static analysis")).toBeNull();
  expect(api.get.mock.calls.map(row=>row[0])).toEqual(["/crucible-evidence","/edr/response/windows-file-control"]);
});
