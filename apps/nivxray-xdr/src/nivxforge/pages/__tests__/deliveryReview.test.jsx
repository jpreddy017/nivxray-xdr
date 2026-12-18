// @vitest-environment jsdom
import React from "react";
import { act, cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import DeliveryReview, { deliverySnapshot } from "@/nivxforge/components/DeliveryReview";
import api from "@/lib/api";

vi.mock("@/lib/api", () => ({ default: { get: vi.fn(), post: vi.fn() } }));

const fixture = () => ({
  readAt: "2026-12-18T08:44:01.433094+00:00", tenant_id: "a",
  computer: { endpoint_id: "one", status: "SILENT",
    telemetry: { last_telemetry_at: "2026-12-16T10:00:01Z", last_heartbeat_at: "2026-12-16T10:00:02Z",
      report_interval_seconds: 30 } },
});
const view = (tenant = "a", endpoint = "one") => <DeliveryReview tenant={tenant} endpoint={endpoint} />;

beforeEach(() => { api.get.mockReset(); api.post.mockReset(); });
afterEach(cleanup);

describe("Delivery review", () => {
  it("shows the separate heartbeat, delivery and retrieval timestamps and only reads the selected device", async () => {
    api.get.mockResolvedValueOnce({ data: fixture() });
    render(view());
    expect(await screen.findByText("Delivery stopped")).toBeTruthy();
    expect(api.get).toHaveBeenCalledWith("/edr/onboarding/computers/one", expect.objectContaining({
      params: { detection_window_hours: 24 }, timeout: 12000, signal: expect.anything() }));
    fireEvent.click(screen.getByText(/Delivery details · read/));
    expect(screen.getByText(/Last telemetry · 2026-12-16 10:00:01 UTC/)).toBeTruthy();
    expect(screen.getByText("2026-12-16 10:00:02 UTC")).toBeTruthy();
    expect(screen.getByText("Unreported")).toBeTruthy();
    expect(screen.getByText("30 s")).toBeTruthy();
    expect(api.post).not.toHaveBeenCalled();
  });
  it.each([
    ["tenant", d => { d.tenant_id = "b"; }],
    ["row tenant", d => { d.computer.tenant_id = "b"; }],
    ["device", d => { d.computer.endpoint_id = "two"; }],
    ["no row", d => { d.computer = null; }],
    ["unresolved", d => { d.computer.status = "NOT_ENROLLED"; }],
    ["revoked connected", d => { d.computer.status = "CONNECTED"; d.computer.credential_state = "REVOKED"; }],
    ["timestamp", d => { d.readAt = "yesterday"; }],
    ["heartbeat date", d => { d.computer.telemetry.last_heartbeat_at = "invalid"; }],
    ["unknown status", d => { d.computer.status = "__proto__"; }],
    ["contradictory delivery", d => { d.computer.status = "ENROLLED_NO_TELEMETRY"; }],
    ["heartbeat absent", d => { d.computer.status = "ALIVE_NO_RECENT_TELEMETRY"; d.computer.telemetry.last_heartbeat_at = null; }],
  ])("rejects %s", (_, mutate) => {
    const data = fixture();
    mutate(data);
    expect(deliverySnapshot(data, "a", "one")).toBeNull();
  });
  it.each([
    ["ALIVE_NO_RECENT_TELEMETRY", 3, "Events queued"],
    ["ALIVE_NO_RECENT_TELEMETRY", 0, "Heartbeat only"],
    ["REVOKED", 0, "Credential revoked"],
    ["ENROLLED_NO_TELEMETRY", null, "No deliveries recorded"],
    ["SILENT", 3, "Delivery stopped"],
    ["CONNECTED", 0, "Within cadence at last check"],
  ])("distinguishes %s with queue depth %s", (status, depth, label) => {
    const data = fixture();
    data.computer.status = status;
    data.computer.telemetry.queue_depth_at_sensor = depth;
    if (status === "ENROLLED_NO_TELEMETRY") data.computer.telemetry.last_telemetry_at = null;
    const summary = deliverySnapshot(data, "a", "one");
    expect(summary.label).toBe(label);
    expect(summary.queued).toBe(depth === null ? "Unreported" : String(depth));
  });
  it("reuses the scoped record without issuing a second lookup and rechecks on demand", async () => {
    render(<DeliveryReview tenant="a" endpoint="one" reading={fixture()} />);
    expect(screen.getByText("Delivery stopped")).toBeTruthy();
    expect(api.get).not.toHaveBeenCalled();
    const next = fixture();
    next.computer.status = "REVOKED";
    api.get.mockResolvedValueOnce({ data: next });
    fireEvent.click(screen.getByRole("button", { name: "Refresh sensor delivery" }));
    expect(await screen.findByText("Credential revoked")).toBeTruthy();
    expect(api.get).toHaveBeenCalledTimes(1);
  });
  it("does not read when no device or tenant is selected", () => {
    const r = render(view("", "one"));
    r.rerender(view("a", "__listed__"));
    r.rerender(view("a", ""));
    expect(api.get).not.toHaveBeenCalled();
  });
  it("marks a silent device's positive queue as a historical reading", () => {
    const reading = fixture();
    reading.computer.telemetry.queue_depth_at_sensor = 125;
    render(<DeliveryReview tenant="a" endpoint="one" reading={reading} />);
    expect(screen.getByText(/Last reported queue · 125/)).toBeTruthy();
    expect(screen.getByText(/Current depth unknown/)).toBeTruthy();
    expect(screen.queryByText("Events queued")).toBeNull();
  });
  it("forgets old evidence on refresh and sanitizes errors", async () => {
    api.get.mockResolvedValueOnce({ data: fixture() }).mockRejectedValueOnce(Error("sensitive detail"));
    render(view());
    await screen.findByText("Delivery stopped");
    fireEvent.click(screen.getByRole("button", { name: "Refresh sensor delivery" }));
    expect(await screen.findByText("Unverified")).toBeTruthy();
    expect(screen.queryByText("Delivery stopped")).toBeNull();
    expect(document.body.textContent).not.toContain("sensitive detail");
    expect(api.get).toHaveBeenCalledTimes(2);
    expect(api.post).not.toHaveBeenCalled();
  });
  it("aborts and ignores a previous customer even with the same endpoint id", async () => {
    let resolve;
    api.get.mockImplementationOnce(() => new Promise(r => { resolve = r; })).mockResolvedValueOnce({ data: null });
    const r = render(view());
    r.rerender(view("b"));
    expect(api.get.mock.calls[0][1].signal.aborted).toBe(true);
    await screen.findByText("Unverified");
    await act(async () => resolve({ data: fixture() }));
    expect(screen.queryByText("Delivery stopped")).toBeNull();
  });
});
