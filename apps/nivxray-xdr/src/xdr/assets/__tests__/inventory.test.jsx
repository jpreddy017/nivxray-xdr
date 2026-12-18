// @vitest-environment jsdom
import React from "react";
import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import api from "@/lib/api";
import { CrucibleScope } from "@/xdr/components/CrucibleScope";
import AssetsPage from "../AssetsPage";

vi.mock("@/lib/api", () => ({ default: { get: vi.fn() } }));
vi.mock("@/lib/auth", () => ({ useAuth: () => ({ user: account }) }));
vi.mock("@/xdr/access/AccessProvider", () => ({ useAccess: () => access }));
vi.mock("@/xdr/XdrShell", () => ({ default: ({ children }) => children }));

const email = "user@example.invalid";
const tenant = "customer-a";
const primary = "/edr/endpoints";
const registry = "/edr/onboarding/computers";
const control = { endpoint_id: "ep_one", hostname: "enrolled-host", enrollment_state: "ENROLLED",
  users: ["sensitive"], worst_label: "suspicious", detections_24h: 0 };
const result = { data: { tenant_id: tenant, computers: [control], count: 1 } };
const timeout = { response: { status: 503, data: { detail: { reason: "INVENTORY_TIMEOUT" } } } };
const scope = { email, tenant };
let access, account;
function tree(grant = scope) {
  return <MemoryRouter><CrucibleScope.Provider value={grant}>
    <AssetsPage />
  </CrucibleScope.Provider></MemoryRouter>;
}
const registryCalls = () => api.get.mock.calls.filter(([url]) => url === registry);
const absent = () => expect(screen.queryByText("enrolled-host")).toBeNull();
beforeEach(() => {
  localStorage.clear();
  localStorage.setItem("nvx_token", "fixture");
  account = { email };
  access = { available: true, principal: email, basis: "TENANT_SCOPED_RBAC_GRANT", crossTenant: false, tenant };
  api.get.mockReset().mockImplementation(async url => {
    if (url === primary) throw timeout;
    if (url === registry) return result;
    return { data: { data: { customers: [] } } };
  });
});
afterEach(() => { cleanup(); localStorage.clear(); });

it("shows a separate read-only enrollment table only with a matching server scope", async () => {
  render(tree());
  await screen.findByText("enrolled-host");
  expect(screen.getByText("Enrolled computers")).toBeTruthy();
  expect(screen.getByRole("alert").textContent).toContain("timed out");
  expect(screen.queryByText("sensitive")).toBeNull();
  expect(screen.queryByText("suspicious")).toBeNull();
  expect(screen.queryByTestId("assets-devices-table")).toBeNull();
  for (const [, options] of api.get.mock.calls) expect(options.headers["X-Tenant-Id"]).toBe(tenant);
  fireEvent.click(screen.getByTestId("assets-tabs-users"));
  expect(screen.getByTestId("assets-tabs-users").textContent).toBe("Users");
  expect(screen.queryByTestId("assets-users-table")).toBeNull();
  absent();
});
it.each([
  { code: "ECONNABORTED" },
  { response: { status: 504 } },
  { response: { status: 500, data: { detail:
    "PlanExecutor error during aggregation :: caused by :: operation exceeded time limit, full error: private" } } },
])("recognizes timeouts without showing database details", async error => {
  api.get.mockRejectedValueOnce(error);
  render(tree());
  await screen.findByText("enrolled-host");
  expect(document.body.textContent).not.toMatch(/private|PlanExecutor/);
});
it.each([401, 403, 428, 429, 500, 503])("does not fall back on generic HTTP %i", async status => {
  api.get.mockRejectedValueOnce({ response: { status, data: { detail: "private" } }, code: "ETIMEDOUT" });
  render(tree());
  await screen.findByRole("alert");
  expect(document.body.textContent).not.toContain("private");
  expect(registryCalls()).toHaveLength(0);
});
it.each([
  { tenant_id: "other" }, { tenant_id: undefined }, { count: 2 },
  { computers: [{ ...control, tenant_id: "other" }] },
  { computers: [control, control], count: 2 },
])("rejects ambiguous or cross-customer enrollment records", async changed => {
  api.get.mockRejectedValueOnce(timeout).mockResolvedValueOnce({ data: { ...result.data, ...changed } });
  render(tree());
  await screen.findByText(/Enrollment data is also unavailable/);
  absent();
});
it("requires matching current principal and approved scope before reading", async () => {
  const view = render(tree(null));
  await screen.findByText("Select a customer");
  view.rerender(tree({ tenant, email: "another@example.invalid" }));
  expect(api.get.mock.calls.some(([url]) => [primary, registry].includes(url))).toBe(false);
});
it("never treats another tenant's RBAC grant as enrollment access", async () => {
  access.tenant = "other";
  render(tree());
  await screen.findByRole("alert");
  expect(registryCalls()).toHaveLength(0);
});
it("rejects a late response after the tenant changes", async () => {
  let respond;
  api.get.mockRejectedValueOnce(timeout).mockReturnValueOnce(new Promise(resolve => { respond = resolve; }));
  const view = render(tree());
  await waitFor(() => expect(registryCalls()).toHaveLength(1));
  view.rerender(tree(null));
  await act(async () => respond(result));
  absent();
});
it("rejects a late response after the session changes", async () => {
  let respond;
  api.get.mockRejectedValueOnce(timeout).mockReturnValueOnce(new Promise(resolve => { respond = resolve; }));
  render(tree());
  await waitFor(() => expect(registryCalls()).toHaveLength(1));
  localStorage.setItem("nvx_token", "replaced");
  await act(async () => respond(result));
  absent();
});
it("clears visible enrollments on sign-out and never shows a zero observation count", async () => {
  render(tree());
  await screen.findByText("enrolled-host");
  expect(screen.getByTestId("assets-tabs-devices").textContent).toBe("Devices");
  localStorage.removeItem("nvx_token");
  act(() => window.dispatchEvent(new StorageEvent("storage", { key: "nvx_token" })));
  absent();
  expect(screen.getByRole("alert").textContent).toContain("session");
});
it("rejects a mismatched observation response without loading enrollments", async () => {
  api.get.mockResolvedValueOnce({ data: { endpoints: [
    { tenant_id: tenant, tenant: "other", hostname: "wrong-customer" },
  ] } });
  render(tree());
  await screen.findByRole("alert");
  expect(screen.queryByText("wrong-customer")).toBeNull();
  expect(registryCalls()).toHaveLength(0);
});
it("shows a successful empty observation inventory without requesting enrollment", async () => {
  api.get.mockResolvedValueOnce({ data: { endpoints: [] } });
  render(tree());
  await screen.findByText("No device is attributed to this tenant");
  expect(registryCalls()).toHaveLength(0);
});
it("displays enrollment refusal without rendering backend errors", async () => {
  api.get.mockRejectedValueOnce(timeout).mockRejectedValueOnce({
    response: { status: 403, data: { detail: "hidden-database-detail" } },
  });
  render(tree());
  await screen.findByText(/Enrollment data is also unavailable/);
  expect(document.body.textContent).not.toContain("hidden-database-detail");
  absent();
});
it("restores observed inventory and users on retry, with no enrollment merge", async () => {
  render(tree());
  await screen.findByText("enrolled-host");
  api.get.mockResolvedValueOnce({ data: { endpoints: [
    { tenant_id: tenant, hostname: "observed-host", device_ref: "device", users: ["observed-user"] },
  ] } });
  fireEvent.click(screen.getByTestId("assets-refresh-top"));
  await screen.findByText("observed-host");
  absent();
  expect(screen.queryByRole("alert")).toBeNull();
  fireEvent.click(screen.getByTestId("assets-tabs-users"));
  await screen.findByText("observed-user");
  expect(registryCalls()).toHaveLength(1);
});
