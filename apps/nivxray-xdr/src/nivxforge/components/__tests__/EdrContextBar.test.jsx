// @vitest-environment jsdom
import React from "react";
import {afterEach,beforeEach,expect,it,vi} from "vitest";
import {render,screen,cleanup} from "@testing-library/react";
import {MemoryRouter} from "react-router-dom";
vi.mock("@/lib/tenant",()=>({activeTenant:vi.fn()}));
vi.mock("@/xdr/api/platformApi",()=>{throw new Error("EDR context must not import XDR API");});
import {activeTenant} from "@/lib/tenant";
import EdrContextBar from "../EdrContextBar";
beforeEach(()=>{activeTenant.mockReturnValue(null);vi.stubGlobal("fetch",vi.fn(()=>{throw new Error("Unexpected network request");}));});
afterEach(()=>{cleanup();vi.unstubAllGlobals();vi.clearAllMocks();});
function show(path){return render(<MemoryRouter initialEntries={[path]}><EdrContextBar/></MemoryRouter>);}
it("renders EDR trajectory and context without fetching XDR",()=>{show("/edr/device-trajectory?device=ep1&incident_id=inc1&raw_event_id=r1&process_iid=p1");expect(screen.getByTestId("edr-breadcrumb-root").getAttribute("href")).toBe("/edr");expect(screen.getByTestId("xdr-crumb-0").textContent).toBe("Device Trajectory");expect(screen.getByTestId("xdr-ctx-endpoint").textContent).toContain("ep1");expect(screen.getByTestId("xdr-ctx-incident").closest("a")).toBeNull();expect(screen.getByTestId("xdr-ctx-evidence").textContent).toContain("r1");expect(screen.getByTestId("xdr-ctx-process").textContent).toContain("p1");expect(fetch).not.toHaveBeenCalled();});
it("keeps customer unresolved despite query parameters",()=>{show("/edr/events?tenant_id=other&customer=other");expect(screen.getByTestId("xdr-context-bar").dataset.customer).toBe("");expect(screen.queryByTestId("xdr-ctx-customer")).toBeNull();});
it("uses authoritative active-tenant accessor without inventing context",()=>{activeTenant.mockReturnValue("bound-tenant");show("/edr/events?tenant_id=other");expect(screen.getByTestId("xdr-context-bar").dataset.customer).toBe("bound-tenant");expect(fetch).not.toHaveBeenCalled();});
it("preserves nested computer trajectory breadcrumbs",()=>{show("/edr/computers/ep1/trajectory");expect(screen.getByTestId("xdr-breadcrumbs").textContent).toBe("NivXForge EDRComputersDeviceTrajectory");});
it("does not render on XDR routes",()=>{const {container}=show("/xdr/incidents");expect(container.textContent).toBe("");expect(fetch).not.toHaveBeenCalled();});
