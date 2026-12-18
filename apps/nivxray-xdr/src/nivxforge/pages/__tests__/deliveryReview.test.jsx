// @vitest-environment jsdom
import React from "react";
import { act, cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import DeliveryReview, { deliverySnapshot } from "@/nivxforge/components/DeliveryReview";
import api from "@/lib/api";

vi.mock("@/lib/api", () => ({ default: { get: vi.fn(), post: vi.fn() } }));

const fixture = () => ({
  count: 1,
  fleet: { evaluated_at: "2026-12-18T08:44:01.433094+00:00", scope: "CALLER_AUTHORISED_FLEET" },
  endpoints: [{ tenant_id: "a", endpoint_id: "one",
    investigability: { state: "INVESTIGABLE" },
    delivery: { state: "BLIND_NO_DELIVERY", basis: "DELIVERY_CEASED",
      last_delivery_at: "2026-12-16T10:00:01Z", last_heartbeat_at: "2026-12-16T10:00:02Z",
      link_confirmed: false, thresholds: { report_interval_s: 30 } } }],
});
const view = (tenant = "a", endpoint = "one") => <DeliveryReview tenant={tenant} endpoint={endpoint} />;

beforeEach(() => { api.get.mockReset(); api.post.mockReset(); });
afterEach(cleanup);

describe("Delivery review", () => {
  it("shows the separate heartbeat, delivery and server evaluation timestamps and only reads the selected device", async () => {
    api.get.mockResolvedValueOnce({ data: fixture() });
    render(view());
    expect(await screen.findByText("Delivery stopped")).toBeTruthy();
    expect(api.get).toHaveBeenCalledWith("/edr/telemetry/freshness", expect.objectContaining({
      params: { endpoint: "one" }, timeout: 12000, signal: expect.anything() }));
    fireEvent.click(screen.getByText(/checked 2026-12-18 08:44:01 UTC/));
    expect(screen.getByText(/Last event received · 2026-12-16 10:00:01 UTC/)).toBeTruthy();
    expect(screen.getByText("2026-12-16 10:00:02 UTC")).toBeTruthy();
    expect(screen.getByText("Unreported")).toBeTruthy();
    expect(screen.getByText("30 s")).toBeTruthy();
    expect(api.post).not.toHaveBeenCalled();
  });
  it.each([
    ["tenant", d => { d.endpoints[0].tenant_id = "b"; }],
    ["device", d => { d.endpoints[0].endpoint_id = "two"; }],
    ["extra row", d => d.endpoints.push(d.endpoints[0])],
    ["no row", d => { d.endpoints = []; }],
    ["unresolved", d => { d.state = "ENDPOINT_NOT_RESOLVED"; }],
    ["fleet fallback", d => { d.fleet.scope = "FLEET_WIDE_NOT_THE_SUPPLIED_IDENTIFIER"; }],
    ["timestamp", d => { d.fleet.evaluated_at = "yesterday"; }],
    ["future", d => { d.endpoints[0].delivery.last_delivery_at = "2036-12-17T10:00:01Z"; }],
    ["unknown basis", d => { d.endpoints[0].delivery.basis = "__proto__"; }],
    ["mismatched basis", d => { d.endpoints[0].delivery.state = "DELIVERING"; }],
    ["invalid backlog", d => { d.endpoints[0].delivery.basis = "DELIVERY_BACKLOGGED_AT_SENSOR"; }],
  ])("rejects %s", (_, mutate) => {
    const data = fixture();
    mutate(data);
    expect(deliverySnapshot(data, "a", "one")).toBeNull();
  });
  it.each([
    ["STALE", "DELIVERY_BACKLOGGED_AT_SENSOR", "Events queued"],
    ["BLIND_NO_DELIVERY", "LINK_ALIVE_NO_NEW_EVIDENCE", "Heartbeat only"],
    ["BLIND_NO_DELIVERY", "CREDENTIAL_REVOKED", "Credential revoked"],
    ["BLIND_NO_DELIVERY", "NEVER_DELIVERED", "No deliveries recorded"],
    ["STALE", "DELIVERY_LATE_LINK_UNCONFIRMED", "Delivery late"],
    ["DELIVERING", "DELIVERY_WITHIN_DECLARED_CADENCE", "Within cadence"],
  ])("keeps %s separate from its cause %s", (state, basis, label) => {
    const data = fixture();
    const row = data.endpoints[0];
    const active = ["LINK_ALIVE_NO_NEW_EVIDENCE", "DELIVERY_BACKLOGGED_AT_SENSOR"].includes(basis);
    Object.assign(row.delivery, { state, basis, link_confirmed: active, queue_depth: label === "Events queued" ? 3 : 0 });
    if (active) row.delivery.last_heartbeat_at = data.fleet.evaluated_at;
    if (state === "DELIVERING") row.delivery.last_delivery_at = data.fleet.evaluated_at;
    if (basis === "NEVER_DELIVERED") row.delivery.last_delivery_at = null;
    row.investigability.state = "RAW_ONLY_NOT_INVESTIGABLE";
    const summary = deliverySnapshot(data, "a", "one");
    expect(summary.label).toBe(label);
    expect(summary.evidence).toBe("Indexed evidence unconfirmed");
  });
  it("does not read when no device or tenant is selected", () => {
    const r = render(view("", "one"));
    r.rerender(view("a", "__listed__"));
    r.rerender(view("a", ""));
    expect(api.get).not.toHaveBeenCalled();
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
