// @vitest-environment jsdom
import React from "react";
import {cleanup, render, screen} from "@testing-library/react";
import {afterEach, expect, it, vi} from "vitest";
import {ControlReference, ObservationLookup} from "./ControlReference";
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
