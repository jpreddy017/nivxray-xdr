// @vitest-environment jsdom
import React, { useState } from "react";
import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import api from "@/lib/api";
import { AuthProvider, useAuth } from "@/lib/auth";
import LoginPage from "@/pages/LoginPage";
import { AccessProvider, useAccess } from "../AccessProvider";
import { CrucibleScope } from "../../components/CrucibleScope";
import XdrScopeNavigator from "../../components/XdrScopeNavigator";
import CruciblePivot from "../../components/CruciblePivot";

vi.mock("@/lib/api", () => ({ default: { get: vi.fn(), post: vi.fn() } }));
const email = "analyst@example.invalid";
const tenant = "test-customer";
const lookup = "/xdr/intelligence/crucible";
const rbac = "/xdr/rbac/me/effective";
const allow = { basis: "TENANT_SCOPED_RBAC_GRANT", principal: email,
  tenant, cross_tenant: false, permissions: ["intel.read"] };
const envelope = data => ({ data: { ok: true, data } });
let grants, scope, auth, access;

function Review() {
  const [resolved, setResolved] = useState(null);
  return <>
    <XdrScopeNavigator onScope={setResolved} />
    <CrucibleScope.Provider value={resolved}>
      <CruciblePivot mode="search" />
    </CrucibleScope.Provider>
  </>;
}
function Host() {
  auth = useAuth();
  access = useAccess();
  return <Routes>
    <Route path="/login" element={<LoginPage />} />
    <Route path={lookup} element={auth.user && !auth.loading && !auth.mustChangePassword ? <Review /> : null} />
  </Routes>;
}
function mount(path = lookup) {
  render(<MemoryRouter initialEntries={[path]}>
    <AuthProvider><AccessProvider><Host /></AccessProvider></AuthProvider>
  </MemoryRouter>);
}
const reads = () => api.get.mock.calls.filter(([u]) => u === rbac);
const button = () => screen.queryByRole("button", { name: "Review reports" });
beforeEach(() => {
  localStorage.clear();
  vi.resetAllMocks();
  scope = { authorized: true, tenant_ids: [tenant], basis: "SINGLE_AUTHORIZED_TENANT" };
  grants = async () => envelope(allow);
  api.get.mockImplementation(async (url) => {
    if (url === "/auth/me") return { data: { email } };
    if (url === "/xdr/scope/authorized") return envelope({ authorized_tenants: [{ customer: tenant }] });
    if (url === rbac) return grants();
    throw Error("Unexpected read " + url);
  });
  api.post.mockImplementation(async (url) => {
    if (url === "/auth/login") return { data: { email, access_token: "fixture" } };
    if (url === "/xdr/scope/select") return envelope(scope);
    throw Error("Unexpected write " + url);
  });
});
afterEach(() => { cleanup(); localStorage.clear(); });

it("loads grants after same-tab login and preserves the Crucible return route", async () => {
  mount("/login?returnTo=" + encodeURIComponent(lookup));
  expect(reads()).toHaveLength(0);
  fireEvent.change(screen.getByTestId("xdr-login-email"), { target: { value: email } });
  fireEvent.change(screen.getByTestId("xdr-login-password"), { target: { value: "test-value" } });
  fireEvent.click(screen.getByTestId("xdr-login-submit"));
  await screen.findByRole("button", { name: "Review reports" });
  expect(screen.getByTestId("xdr-scope-label").textContent).toBe(tenant);
  expect(reads()).toHaveLength(1);
  expect(api.post.mock.calls.map(([url]) => url)).toEqual(["/auth/login", "/xdr/scope/select"]);
});

it("waits for the forced password gate to clear", async () => {
  localStorage.setItem("nvx_token", "fixture");
  localStorage.setItem("nvx_email", email);
  api.get.mockRejectedValueOnce({ response: { status: 428 } });
  mount();
  await waitFor(() => expect(auth.mustChangePassword).toBe(true));
  expect(reads()).toHaveLength(0);
  await act(() => auth.resolveSession());
  await screen.findByRole("button", { name: "Review reports" });
  expect(reads()).toHaveLength(1);
});

it("drops a late previous grant even if the transport ignores cancellation", async () => {
  let complete;
  grants = () => new Promise(resolve => { complete = resolve; });
  localStorage.setItem("nvx_token", "original");
  mount();
  await waitFor(() => expect(reads()).toHaveLength(1));
  expect(button()).toBeNull();
  grants = async () => envelope({ ...allow, permissions: [] });
  await act(() => auth.login(email, "test-value"));
  await screen.findByText(/lacks permission/);
  expect(reads()[0][1].signal.aborted).toBe(true);
  await act(async () => complete(envelope(allow)));
  expect(access.can("intel.read")).toBe(false);
  expect(button()).toBeNull();
});

it("removes a loaded scope when a different tab changes the session", async () => {
  localStorage.setItem("nvx_token", "original");
  mount();
  await screen.findByRole("button", { name: "Review reports" });
  act(() => window.dispatchEvent(new StorageEvent("storage", { key: "nvx_token" })));
  expect(access.can("intel.read")).toBeNull();
  expect(button()).toBeNull();
});

it.each([
  ["a missing intel.read permission", { permissions: ["incidents.read"] }, {}, false],
  ["a mismatched principal", { principal: "other@example.invalid" }, {}, null],
  ["an unidentified permission basis", { basis: "UNKNOWN" }, {}, null],
  ["a mismatched grant customer", { tenant: "other" }, {}, true],
  ["more than one authorized customer", {}, { tenant_ids: [tenant, "other"] }, true],
  ["a denied scope", {}, { authorized: false }, true],
])("withholds report review for %s", async (_case, change, scopeChange, canRead) => {
  localStorage.setItem("nvx_token", "fixture");
  grants = async () => envelope({ ...allow, ...change });
  scope = { ...scope, ...scopeChange };
  mount();
  await waitFor(() => {
    expect(reads()).toHaveLength(1);
    expect(screen.getByTestId("xdr-scope-label").textContent).not.toMatch(/NOT RESOLVED/);
    expect(access.loading).toBe(false);
  });
  expect(access.can("intel.read")).toBe(canRead);
  expect(button()).toBeNull();
});

it("keeps the platform role gated on one server-authorized customer", async () => {
  localStorage.setItem("nvx_token", "fixture");
  grants = async () => envelope({ ...allow, tenant: null, cross_tenant: true, basis: "CROSS_TENANT_ADMIN_ROLE" });
  mount();
  await screen.findByRole("button", { name: "Review reports" });
  expect(reads()).toHaveLength(1);
});
