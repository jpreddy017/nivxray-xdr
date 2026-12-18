import { beforeEach, describe, expect, it, vi } from "vitest";
vi.mock("@/lib/api", () => ({ default: { get: vi.fn() } }));
vi.mock("@/nivxforge/edrApi", () => { throw new Error("XDR platform client must not load EDR client"); });
import api from "@/lib/api";
import { getSessionContext, getPendingApprovals, getResponseEngineHealth } from "../platformApi";
describe("XDR platform API boundary", () => {
 beforeEach(() => vi.resetAllMocks());
 it("unwraps the server-authorized session without changing tenant context", async () => {
  const context = { tenant_id: "tenant-a", role: "analyst" };
  api.get.mockResolvedValue({data: {ok: true, data: context}});
  expect(await getSessionContext()).toBe(context);
  expect(api.get).toHaveBeenCalledWith("/xdr/rbac/session-context");
 });
 it("keeps an absent session absent", async () => {
  api.get.mockResolvedValue({data: {}});
  expect(await getSessionContext()).toBeNull();
 });
 it.each([[getPendingApprovals, "/xdr/respond/pending-approvals"], [getResponseEngineHealth, "/xdr/respond/health"]])("preserves response payload for %s", async (call, route) => {
  const payload = {status: "unavailable", items: []};
  api.get.mockResolvedValue({data: payload});
  expect(await call()).toBe(payload);
  expect(api.get).toHaveBeenCalledWith(route);
 });
 it.each([getSessionContext, getPendingApprovals, getResponseEngineHealth])("propagates authorization refusal for %s", async call => {
  const refusal = {response: {status: 403, data: {detail: {code: "TENANT_DENIED"}}}};
  api.get.mockRejectedValue(refusal);
  await expect(call()).rejects.toBe(refusal);
 });
});
