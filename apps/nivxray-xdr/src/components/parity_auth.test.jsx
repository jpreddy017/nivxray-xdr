// @vitest-environment jsdom
import React from "react";
import { render, screen, cleanup, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { MemoryRouter } from "react-router-dom";
import AccountsPage from "../pages/AccountsPage";
import ForgotPasswordPage from "../pages/ForgotPasswordPage";
import ResetPasswordPage from "../pages/ResetPasswordPage";
import { AuthProvider, useAuth } from "../lib/auth";
import api from "../lib/api";
import { documentTitleFor, PRODUCT_SCOPE } from "../productScope";
vi.mock("../lib/api", () => ({ default: {get:vi.fn(), post:vi.fn()} }));
const mount = (path,ui) => render(<MemoryRouter initialEntries={[path]}>{ui}</MemoryRouter>);
beforeEach(() => { vi.resetAllMocks(); localStorage.clear(); });
afterEach(() => { cleanup(); localStorage.clear(); });
function Gate() {
  const {loading, mustChangePassword, user} = useAuth();
  if (loading) return null;
  return mustChangePassword ? <p>Reset required</p> : (user ? <AccountsPage/> : <p>Signed out</p>);
}
describe("Scoped sign-in and account access", () => {
  for (const scope of ["edr","xdr"]) {
    it("resolves the tab title for "+scope, () => {
      expect(documentTitleFor("/"+scope+"/investigate")).toBe((PRODUCT_SCOPE||scope)==="edr" ? "NivXForge EDR":"NivXRay XDR");
    });
  }
  it("returns an EDR operator to the EDR login without submitting", () => {
    mount("/edr/forgot-password", <ForgotPasswordPage/>);
    expect(screen.getByTestId("back-to-login").getAttribute("href")).toBe("/edr/login");
    expect(api.post).not.toHaveBeenCalled();
  });
  it("does not send an incomplete reset token", () => {
    mount("/reset-password",<ResetPasswordPage/>);
    expect(screen.getByTestId("reset-missing-token")).toBeTruthy();
    expect(api.post).not.toHaveBeenCalled();
  });
  it("keeps the password replacement screen blocking while status is 428", async () => {
    localStorage.setItem("nvx_token","fixture");
    api.get.mockRejectedValueOnce({response:{status:428}});
    mount("/xdr/accounts",<AuthProvider><Gate/></AuthProvider>);
    await screen.findByText("Reset required");
    expect(api.get).toHaveBeenCalledTimes(1);
    expect(localStorage.getItem("nvx_token")).toBe("fixture");
  });
  it("does not request the admin directory for an analyst", async () => {
    localStorage.setItem("nvx_token","fixture");
    api.get.mockResolvedValueOnce({data:{role:"analyst",email:"operator@example.invalid"}});
    mount("/edr/accounts",<AuthProvider><Gate/></AuthProvider>);
    await screen.findByRole("alert");
    expect(api.get).toHaveBeenCalledTimes(1);
    expect(api.get).toHaveBeenCalledWith("/auth/me");
  });
  it("permits an authenticated admin to read the directory without resetting anyone", async () => {
    localStorage.setItem("nvx_token","fixture");
    api.get.mockResolvedValueOnce({data:{role:"admin",email:"admin@example.invalid"}})
      .mockResolvedValueOnce({data:{accounts:[],total:0}});
    mount("/xdr/accounts",<AuthProvider><Gate/></AuthProvider>);
    await waitFor(()=>expect(api.get).toHaveBeenCalledWith("/admin/accounts"));
    expect(api.post).not.toHaveBeenCalled();
  });
});
