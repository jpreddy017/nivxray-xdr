// @vitest-environment jsdom
import React from "react";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { act, cleanup, fireEvent, render, screen } from "@testing-library/react";
import { beforeEach, afterEach, vi, describe, it, expect } from "vitest";
import api from "@/lib/api";
import { bindServerTenant, resetServerTenant } from "@/lib/tenant";
import XdrInvestigationsListPage from "./XdrInvestigationsListPage";
import XdrInvestigationWorkspacePage from "./XdrInvestigationWorkspacePage";

vi.mock("@/lib/api", () => ({ default: { get: vi.fn() } }));
vi.mock("@/xdr/XdrShell", () => ({ default: ({ children }) => children }));

const id = "case_golden_cobalt_strike_dd1b3387";
const target = "/xdr/investigations/" + id + "/_engine?tab=";
const root = "/v2/cases/" + id;
const row = { artifact_iid: "art_123456789abc", source: "golden-corpus", kind: "text",
  value: "Sample reference", sha256: "a".repeat(64), related_case_ids: [id] };
const envelope = { ok: true, case_id: id, engine_association: { case_id: id, state: "ASSOCIATED" } };
const body = { ...envelope, artifacts: [row], count: 1 };
const story = { ...envelope, header: { case_id: id, event_count: 1 },
  story: [{ text: "Observed file event", tactic: "collection" }] };
const mount = (route = target + "evidence") => render(<MemoryRouter initialEntries={[route]}>
  <Routes>
    <Route path="/xdr/investigations" element={<XdrInvestigationsListPage />} />
    <Route path="/xdr/investigations/:caseId/_engine" element={<XdrInvestigationWorkspacePage />} />
    <Route path="/xdr/incidents/:incidentId" element={<p>Incident registry</p>} />
  </Routes>
</MemoryRouter>);

beforeEach(() => {
  resetServerTenant();
  bindServerTenant("example-tenant");
  api.get.mockReset();
});
afterEach(() => { cleanup(); resetServerTenant(); });

describe("investigation navigation", () => {
  it("opens a golden case with validation labels and renders only the requested V2 projection", async () => {
    api.get.mockResolvedValueOnce({ data: [{ id, name: "Sample", tags: ["golden"] }] })
      .mockResolvedValueOnce({ data: story }).mockResolvedValueOnce({ data: body });
    mount("/xdr/investigations");
    await screen.findByText("Validation data");
    fireEvent.click(screen.getByTestId("open-case-" + id));
    await screen.findByText("Observed file event");
    expect(screen.getByTestId("case-validation-data")).toBeTruthy();
    fireEvent.click(screen.getByRole("tab", { name: "Evidence" }));
    await screen.findByText(row.value);
    expect(screen.getByText(row.artifact_iid)).toBeTruthy();
    expect(screen.getByText(row.sha256)).toBeTruthy();
    expect(api.get.mock.calls.map(([url]) => url)).toEqual([
      "/v2/cases", root + "/investigation?limit=500&profile=soc_balanced", root + "/artifacts?limit=500",
    ]);
  });
  it("lets the evidence tab load even while the graph is stalled and cancels the graph request", async () => {
    api.get.mockImplementationOnce(() => new Promise(() => {})).mockResolvedValueOnce({ data: body });
    mount(target + "story");
    const signal = api.get.mock.calls[0][1].signal;
    fireEvent.click(screen.getByRole("tab", { name: "Evidence" }));
    await screen.findByText(row.value);
    expect(signal.aborted).toBe(true);
  });
  it("uses the incident route for a record from the incident registry", async () => {
    api.get.mockRejectedValueOnce({ response: { status: 403 } }).mockResolvedValueOnce({
      data: { incidents: [{ id: "inc1", name: "Example incident" }] },
    });
    mount("/xdr/investigations");
    fireEvent.click(await screen.findByTestId("open-case-inc1"));
    await screen.findByText("Incident registry");
    expect(api.get).toHaveBeenCalledTimes(2);
  });
  it("shows timeout and retries just the requested read", async () => {
    api.get.mockRejectedValueOnce({ code: "ECONNABORTED" }).mockResolvedValueOnce({ data: body });
    mount();
    await screen.findByText(/request timed out/);
    fireEvent.click(screen.getByRole("button", { name: "Retry" }));
    await screen.findByText(row.value);
    expect(api.get.mock.calls.map(([url]) => url)).toEqual(Array(2).fill(root + "/artifacts?limit=500"));
  });
  it.each([403, 404, 503])("keeps HTTP %i distinct from empty evidence without substituting an incident", async status => {
    api.get.mockRejectedValueOnce({ response: { status } });
    mount();
    expect((await screen.findByRole("alert")).textContent).toMatch(/unavailable/);
    expect(screen.queryByText("No extracted artifact is recorded")).toBeNull();
    expect(api.get).toHaveBeenCalledOnce();
  });
  it.each([{ case_id: "foreign" }, { count: 3 }, { tenant_id: "foreign" },
    { artifacts: [{ ...row, related_case_ids: ["another"] }] }])("rejects mismatched evidence", async override => {
    api.get.mockResolvedValueOnce({ data: { ...body, ...override } });
    mount();
    await screen.findByText(/could not be verified/);
    expect(screen.queryByText(row.value)).toBeNull();
  });
  it("does not label absent observations benign, including the empty engine default", async () => {
    api.get.mockResolvedValueOnce({ data: { ...envelope, header: { case_id: id, verdict_band: "benign",
      event_count: 0, confidence: 0, device_score: 0 } } });
    mount(target + "verdict");
    await screen.findByText("UNKNOWN");
    expect(screen.queryByText("BENIGN")).toBeNull();
    expect(screen.queryByText("0 / 100")).toBeNull();
  });
  it("prevents old evidence returning on a customer switch", async () => {
    let resolve;
    api.get.mockImplementationOnce(() => new Promise(done => { resolve = done; }))
      .mockRejectedValueOnce({ response: { status: 404 } });
    mount();
    act(() => bindServerTenant("foreign"));
    await act(async () => resolve({ data: body }));
    await screen.findByRole("alert");
    expect(screen.queryByText(row.value)).toBeNull();
  });
});
