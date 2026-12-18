import { beforeEach, expect, it, vi } from "vitest";
vi.mock("@/lib/api", () => ({ default: { get: vi.fn() } }));
vi.mock("@/nivxforge/edrApi", () => { throw new Error("Integration must not import EDR frontend"); });
import api from "@/lib/api";
import * as endpoints from "../endpointApi";
import * as artifacts from "../artifactApi";
beforeEach(() => vi.resetAllMocks());
it("preserves all-time trajectory semantics", async () => {
 api.get.mockResolvedValue({data: {events: []}});
 await endpoints.getDeviceTrajectory("device-a", 0);
 expect(api.get).toHaveBeenCalledWith("/edr/device-trajectory", {params: {device: "device-a", all_time: true}});
});
it("preserves bounded trajectory default", async () => {
 api.get.mockResolvedValue({data: {events: []}});
 await endpoints.getDeviceTrajectory("device-a");
 expect(api.get).toHaveBeenCalledWith("/edr/device-trajectory", {params: {device: "device-a", hours: 24}});
});
it("keeps missing artifacts distinct from empty successful evidence", async () => {
 api.get.mockResolvedValue({status: 404, data: {detail: "not found"}});
 expect(await artifacts.getDecodedArtifact("a/b")).toEqual({status: 404, data: {detail: "not found"}});
 const [url, options] = api.get.mock.calls[0];
 expect(url).toBe("/v2/decoded-artifacts/a%2Fb");
 expect(options.validateStatus(404)).toBe(true);
 expect(options.validateStatus(200)).toBe(true);
 for (const code of [401,403,429,500]) expect(options.validateStatus(code)).toBe(false);
});
it.each(Object.entries({...endpoints,...artifacts}))("propagates authorization refusal: %s", async (_name, call) => {
 const error={response:{status:403,data:{detail:{code:"TENANT_DENIED"}}}};
 api.get.mockRejectedValue(error);
 await expect(call("value")).rejects.toBe(error);
});
it.each(Object.entries({...endpoints,...artifacts}))("does not turn outage into empty evidence: %s", async (_name, call) => {
 const error=new Error("integration unavailable");
 api.get.mockRejectedValue(error);
 await expect(call("value")).rejects.toBe(error);
});
