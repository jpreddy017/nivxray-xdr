// @vitest-environment jsdom
import React from "react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter, Route, Routes, useLocation } from "react-router-dom";
import { bindServerTenant, resetServerTenant, TENANT_HEADER } from "@/lib/tenant";
import api from "@/lib/api";
import { clearPivot, initialDigest, sandboxEnabled, stagePivot } from "@/nivxforge/components/SandboxPivot";
import EdrCruciblePage from "@/nivxforge/pages/EdrCruciblePage";
import { eventDigest, sha256, targetDigest } from "../fileDigest";
import { buildModel, narrative } from "../model";
import TrajectoryPage from "../TrajectoryPage";

vi.mock("@/lib/api", () => ({ default: { get: vi.fn(), post: vi.fn() } }));
vi.mock("@/lib/auth", () => ({ useAuth: () => ({ user: { email: "analyst@lab.test" } }) }));
vi.mock("@/nivxforge/NivXForgeConsole", () => ({ default: ({ children }) => children }));
vi.mock("@/nivxforge/pages/CrucibleStatus", () => ({ default: () => null }));
global.ResizeObserver = class { observe() {} unobserve() {} disconnect() {} };

// Vite replaces EDR_EVIDENCE with a boolean literal. Vitest stringifies
// process.env.* values, so emulate the production defines for this test file.
vi.hoisted(() => {
  vi.stubGlobal("process", Object.assign(Object.create(process), {
    env: { ...process.env, REACT_APP_PRODUCT_SCOPE: "edr", REACT_APP_EDR_EVIDENCE: true },
  }));
});
const A = "a".repeat(64), B = "b".repeat(64);
const TENANT = "acme-corp";
const event = {
  event_type: "process_create", image: "C:\\sensitive\\control.exe", process_iid: "p1",
  timestamp_instant_ms: Date.now() - 2000, event_iid: "ev1",
  file_sha256: B, file_artefacts: [{ path: "C:\\other\\second.dll", sha256: B }],
  e3_doc: { raw: { process_image_hashes: { sha256: A.toUpperCase() } } },
};

beforeEach(() => {
  vi.resetAllMocks();
  resetServerTenant();
  bindServerTenant(TENANT, { switchable: false });
});
afterEach(() => { cleanup(); clearPivot(); resetServerTenant(); vi.restoreAllMocks(); });

describe("file identity is per event and object", () => {
  it.each([null, "a".repeat(63), "x".repeat(64), A + " ", [A], {}])("rejects invalid digests %s", value => {
    expect(sha256(value)).toBeNull();
  });
  it("never pivots from an executable's path to an unrelated first artefact", () => {
    expect(targetDigest(event)).toBe(A);
    expect(targetDigest({ ...event, e3_doc: {} })).toBeNull();
    expect(targetDigest({ ...event, file_artefacts: [{ path: event.image, sha256: B }] })).toBeNull();
  });
  it("uses the exact file on a multi-file observation and an exact actor instance", () => {
    const file = { event_type: "file_create", file: "/tmp/target", image: event.image,
      event_iid: "ev2", timestamp_instant_ms: Date.now(), process_iid: "p1", file_sha256: A,
      file_artefacts: [{ path: "/tmp/source", sha256: A }, { path: "/tmp/target", sha256: B }] };
    const model = buildModel([event, file, { ...file, event_iid: "ev3", process_iid: "p2", timestamp_instant_ms: Date.now()+1 }], [], "windows");
    expect(eventDigest(model.items[1])).toBe(B);
    expect(model.items[1].actorDigest).toBe(A);
    expect(model.items[2].actorDigest).toBeNull();
  });
  it("keeps separate file versions and never borrows the timeline row's hash", () => {
    const next = { ...event, event_iid: "ev2", process_iid: "p2", timestamp_instant_ms: Date.now(),
      e3_doc: { raw: { process_image_hashes: { sha256: B } } } };
    const { items } = buildModel([event, next], [], "windows");
    expect(items[0].target).toBe(items[1].target);
    expect(items.map(eventDigest)).toEqual([A, B]);
    expect(narrative(items[1]).flat().filter(t => t.hash).map(t => t.hash)).toEqual([B]);
  });
});

function mount({ label = "REAL PRODUCTION EVIDENCE", entry = event, response = {} } = {}) {
  api.get.mockImplementation(async (url, opts) => {
    if (url.endsWith("/trajectory")) return { data: { v3: {
      events: [entry], lane_axis: { lanes: [] }, computer: { hostname: "WS-ONE" },
      activity: { days: [] }, e3_preview: { data_label: label },
    } } };
    if (url === "/crucible-evidence") return { status: 200, data: {
      schema: "nivx.crucible.handoff.v1", tenant: TENANT, sha256: opts.headers["X-NivX-SHA256"],
      state: "outside_policy", enforcement: "DISABLED", ...response,
    } };
    return { data: { techniques: [], hours: [] } };
  });
  let location;
  function Location() { location = useLocation(); return null; }
  render(<MemoryRouter initialEntries={["/edr/device-trajectory?device=ep_test"]}>
    <Location />
    <Routes>
      <Route path="/edr/device-trajectory" element={<TrajectoryPage device="ep_test" />} />
      <Route path="/edr/crucible/:view?" element={<EdrCruciblePage />} />
    </Routes>
  </MemoryRouter>);
  return () => location;
}

describe("file actions on a mounted V3 trajectory", () => {
  it("offers the same hash menu with either mouse button and supports Escape", async () => {
    mount();
    const chip = await screen.findByTestId("dt-target-hash");
    for (const open of [fireEvent.click, fireEvent.contextMenu]) {
      open(chip);
      const dialog = screen.getByRole("dialog", { name: "File actions" });
      expect(dialog.textContent).toContain(A);
      expect(dialog.textContent).not.toContain(B);
      expect(screen.getByTestId("v3-ctx-file-analysis").disabled).toBe(!sandboxEnabled);
      expect(screen.getByTestId("v3-ctx-file-trajectory")).toBeTruthy();
      expect(screen.getByTestId("v3-ctx-copy-hash")).toBeTruthy();
      fireEvent.keyDown(dialog, { key: "Escape" });
      expect(screen.queryByRole("dialog")).toBeNull();
    }
    expect(api.post).not.toHaveBeenCalled();
  });
  it.each([{ label: "PERF FIXTURE" }, { entry: { ...event, tenant_id: "another-tenant" } }])
    ("blocks untrusted source %j", async options => {
      mount(options);
      fireEvent.click(await screen.findByTestId("dt-target-hash"));
      expect(screen.getByTestId("v3-ctx-file-analysis").disabled).toBe(true);
    });
  it("keeps analysis and File Trajectory unavailable for an event without a target hash", async () => {
    mount({ entry: { ...event, e3_doc: {} } });
    fireEvent.contextMenu(await screen.findByTestId("v3-activity-row-0"));
    expect(screen.getByTestId("v3-ctx-file-analysis").disabled).toBe(true);
    expect(screen.getByTestId("v3-ctx-file-trajectory").disabled).toBe(true);
  });
});

describe("production EDR integration", () => {
  it("opens File Analysis, keeps the hash on reports, returns to the originating event and never posts", async () => {
    const location = mount();
    fireEvent.click(await screen.findByTestId("dt-target-hash"));
    fireEvent.click(screen.getByTestId("v3-ctx-file-analysis"));
    await screen.findByText(/outside the current submission policy/);
    const modal = screen.getByRole("dialog", { name: "Analyze file" });
    expect(location().pathname).toBe("/edr/device-trajectory");
    expect(modal.textContent).toContain("control.exe");
    expect(modal.textContent).toContain("WS-ONE");
    expect(modal.textContent).toContain("Executed image");
    expect(modal.textContent).toContain(A);
    expect(modal.textContent).not.toContain("sensitive");
    expect(modal.querySelector("time").dateTime).toBe(new Date(event.timestamp_instant_ms).toISOString());
    fireEvent.click(screen.getByRole("button", { name: "Open File Analysis" }));
    await screen.findByText(/outside the current submission policy/);
    expect(screen.getByLabelText("File SHA-256").value).toBe(A);
    expect(screen.getByLabelText("Device Trajectory context").textContent).toContain("WS-ONE");
    expect(screen.getByLabelText("Device Trajectory context").textContent).toContain("control.exe");
    expect(location().pathname).toBe("/edr/crucible/analysis");
    expect(JSON.stringify(location())).not.toMatch(/sensitive|control\.exe|WS-ONE|a{64}/);
    expect(api.get).toHaveBeenCalledWith("/crucible-evidence", expect.objectContaining({
      headers: { [TENANT_HEADER]: TENANT, "X-NivX-SHA256": A },
    }));
    fireEvent.click(screen.getByRole("link", { name: "Analysis Reports" }));
    expect(location().pathname).toBe("/edr/crucible/reports");
    expect(screen.getByLabelText("File SHA-256").value).toBe(A);
    fireEvent.click(screen.getByText(/Back to Device Trajectory/));
    await waitFor(() => expect(location().pathname).toBe("/edr/device-trajectory"));
    expect(location().search).toContain("event=ev1");
    await screen.findByTestId("v3-narrative");
    expect(api.post).not.toHaveBeenCalled();
  });
  it("checks the secondary file digest and rejects a response for another customer", async () => {
    mount({ response: { state: "eligible", tenant: "wrong" } });
    fireEvent.click(await screen.findByTestId("v3-activity-row-0"));
    fireEvent.click(await screen.findByTestId("dt-observed-hash"));
    fireEvent.click(screen.getByTestId("v3-ctx-file-analysis"));
    await screen.findByText(/could not verify this lookup/);
    const modal = screen.getByRole("dialog", { name: "Analyze file" });
    expect(modal.textContent).toContain("second.dll");
    expect(modal.textContent).toContain(B);
    expect(modal.textContent).not.toContain(A);
    fireEvent.click(screen.getByRole("button", { name: "Open File Analysis" }));
    await screen.findByText(/could not verify this lookup/);
    expect(screen.getByLabelText("File SHA-256").value).toBe(B);
    expect(screen.getByLabelText("Device Trajectory context").textContent).toContain("second.dll");
    expect(screen.queryByText("Request static analysis")).toBeNull();
    expect(api.post).not.toHaveBeenCalled();
  });
  it("displays a current hash-bound receipt, keeps it on reports and drops provenance on edit", async () => {
    const now = Math.floor(Date.now() / 1000);
    const report = {
      schema: "nivx.crucible.static.receipt.v1", tenant: TENANT, sha256: A,
      verdict: "INCONCLUSIVE", daily: 28214, clamav: "NO_FINDINGS",
      job_id: "c".repeat(32), report_sha256: "d".repeat(64),
      completed_at: now - 5, issued_at: now, expires_at: now + 600,
    };
    mount({ response: { state: "verified", report } });
    fireEvent.contextMenu(await screen.findByTestId("v3-activity-row-0"));
    fireEvent.click(screen.getByTestId("v3-ctx-file-analysis"));
    await screen.findByText("Verified Crucible receipt");
    expect(screen.getByRole("dialog", { name: "Analyze file" }).textContent).toContain(report.job_id);
    fireEvent.click(screen.getByRole("button", { name: "Open File Analysis" }));
    await screen.findByText("Verified Crucible receipt");
    fireEvent.click(screen.getByRole("link", { name: "Analysis Reports" }));
    expect(screen.getByText(report.report_sha256)).toBeTruthy();
    expect(screen.getByText(report.job_id)).toBeTruthy();
    expect(screen.getByText(/daily database 28214/)).toBeTruthy();
    expect(screen.getByText("Inconclusive")).toBeTruthy();
    fireEvent.change(screen.getByLabelText("File SHA-256"), { target: { value: B } });
    expect(screen.queryByText(report.report_sha256)).toBeNull();
    expect(screen.queryByText(/WS-ONE/)).toBeNull();
    expect(api.post).not.toHaveBeenCalled();
  });
  it("keeps the explicitly authorized submission opt-in and avoids replaying the handoff", async () => {
    const location = mount({ response: { state: "eligible" } });
    fireEvent.click(await screen.findByTestId("v3-activity-row-0"));
    fireEvent.click(await screen.findByTestId("v3-hash-chip"));
    fireEvent.click(screen.getByTestId("v3-ctx-file-analysis"));
    await screen.findByRole("button", { name: "Request static analysis" });
    expect(api.post).not.toHaveBeenCalled();
    fireEvent.click(screen.getByRole("button", { name: "Open File Analysis" }));
    await screen.findByRole("button", { name: "Request static analysis" });
    expect(initialDigest(location().state.sandboxPivot, { tenant: TENANT, actor: "analyst@lab.test" })).toBe("");
    fireEvent.click(screen.getByRole("link", { name: "Submitted Files" }));
    expect(screen.getByLabelText("File SHA-256").value).toBe(A);
    expect(screen.queryByText("Request static analysis")).toBeNull();
    expect(api.post).not.toHaveBeenCalled();
  });
  it("restores keyboard focus and the same route when Escape closes the dialog", async () => {
    const location = mount();
    const trigger = await screen.findByTestId("dt-target-hash");
    trigger.focus();
    fireEvent.click(trigger);
    fireEvent.click(screen.getByTestId("v3-ctx-file-analysis"));
    const close = screen.getByRole("button", { name: "Close file analysis" });
    expect(document.activeElement).toBe(close);
    fireEvent.keyDown(close, { key: "Tab", shiftKey: true });
    expect(document.activeElement).toBe(screen.getByRole("button", { name: "Open File Analysis" }));
    fireEvent.keyDown(document.activeElement, { key: "Tab" });
    expect(document.activeElement).toBe(close);
    fireEvent.keyDown(close, { key: "Escape" });
    expect(document.activeElement).toBe(trigger);
    expect(location().pathname).toBe("/edr/device-trajectory");
    expect(screen.queryByRole("dialog")).toBeNull();
  });
  it.each(["nvx_email", "nvx_tenant", "nvx_token"])("revokes the open modal when %s changes", async key => {
    mount({ response: { state: "eligible" } });
    fireEvent.click(await screen.findByTestId("dt-target-hash"));
    fireEvent.click(screen.getByTestId("v3-ctx-file-analysis"));
    await screen.findByRole("button", { name: "Request static analysis" });
    fireEvent(window, new StorageEvent("storage", { key }));
    expect(screen.queryByRole("dialog")).toBeNull();
    expect(screen.queryByText("Request static analysis")).toBeNull();
    expect(api.post).not.toHaveBeenCalled();
  });
  it("shows denied access and never offers a request if the server refused evidence", async () => {
    mount();
    fireEvent.click(await screen.findByTestId("dt-target-hash"));
    api.get.mockRejectedValueOnce({ response: { status: 403 } });
    fireEvent.click(screen.getByTestId("v3-ctx-file-analysis"));
    await screen.findByText(/cannot review evidence for the selected customer/);
    expect(screen.queryByText("Request static analysis")).toBeNull();
    expect(api.post).not.toHaveBeenCalled();
  });
  it("binds lookup to the active tenant, actor and handoff lifetime", () => {
    const scope = { tenant: TENANT, actor: "analyst@lab.test" };
    const id = stagePivot(scope, A).state.sandboxPivot;
    expect(initialDigest(id, scope)).toBe(A);
    expect(initialDigest(id, { ...scope, actor: "someone@lab.test" })).toBe("");
    expect(initialDigest(id, { ...scope, tenant: "other" })).toBe("");
    expect(stagePivot({ ...scope, tenant: "other" }, A)).toBeNull();
    expect(stagePivot(scope, "broken")).toBeNull();
    vi.spyOn(Date, "now").mockReturnValue(Date.now() + 31000);
    expect(initialDigest(id, scope)).toBe("");
  });
});
