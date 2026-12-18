// @vitest-environment jsdom
import React from "react";
import { webcrypto } from "node:crypto";
import { MemoryRouter } from "react-router-dom";
import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import api from "@/lib/api";
import { bindServerTenant, resetServerTenant } from "@/lib/tenant";
import HashLookup from "../HashLookup";

// Vitest normally coerces the production boolean define to a string.
vi.hoisted(() => {
  vi.stubGlobal("process", Object.assign(Object.create(process), {
    env: { ...process.env, REACT_APP_PRODUCT_SCOPE: "edr", REACT_APP_EDR_EVIDENCE: true },
  }));
  vi.stubGlobal("crypto", undefined);
});
vi.mock("@/lib/api", () => ({ default: { get: vi.fn(), post: vi.fn() } }));
const session = vi.hoisted(() => ({ user: { email: "analyst@lab.test" } }));
vi.mock("@/lib/auth", () => ({ useAuth: () => session }));

const abc = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
const tenant = "acme-corp";
const request = vi.fn();
const file = (attrs = {}) => ({ name: "test.txt", size: 3,
  arrayBuffer: vi.fn(async () => new TextEncoder().encode("abc").buffer), ...attrs });
const choose = item => fireEvent.change(screen.getByLabelText("Local file"), { target: { files: [item] } });
const form = (options = {}) => <MemoryRouter>
  <HashLookup customer={tenant} localFile onDigest={request} {...options} />
</MemoryRouter>;
const apply = () => screen.getByRole("button", { name: "Apply hash" });
const input = () => screen.getByLabelText("File SHA-256");

beforeEach(() => {
  vi.clearAllMocks();
  vi.stubGlobal("crypto", webcrypto);
  session.user = { email: "analyst@lab.test" };
  resetServerTenant();
  bindServerTenant(tenant, { switchable: false });
});
afterEach(() => {
  cleanup();
  resetServerTenant();
  expect(api.get).not.toHaveBeenCalled();
  expect(api.post).not.toHaveBeenCalled();
});

describe("local file analysis", () => {
  it("hashes real bytes with Web Crypto, exposes only a safe basename, sends only the digest on Apply", async () => {
    render(form());
    const item = file({ name: "C:\\private\\test\u202e.txt\n" });
    choose(item);
    await waitFor(() => expect(input().value).toBe(abc));
    expect(screen.getByText("test.txt")).toBeTruthy();
    expect(screen.getByRole("status").textContent).toContain("3 bytes");
    expect(document.body.textContent).not.toContain("C:\\private");
    expect(screen.getByLabelText("Local file").form).toBeNull();
    expect(screen.getByRole("link").getAttribute("href")).toBe("/edr/files");
    expect(request).not.toHaveBeenCalled();
    fireEvent.click(apply());
    expect(request.mock.calls).toEqual([[abc]]);
    fireEvent.click(screen.getByText("Clear"));
    expect(input().value).toBe("");
    expect(screen.queryByText("test.txt")).toBeNull();
  });
  it("refuses oversized files before reading, and clears the previous hash", () => {
    render(form({ initialHash: abc }));
    const item = file({ size: 20 * 1024 * 1024 + 1 });
    choose(item);
    expect(item.arrayBuffer).not.toHaveBeenCalled();
    expect(screen.getByText(/Choose a file up to 20 MiB/)).toBeTruthy();
    expect(apply().disabled).toBe(true);
    expect(request.mock.calls).toEqual([[""]]);
  });
  it("accepts the inclusive 20 MiB boundary without submitting it", async () => {
    const size = 20 * 1024 * 1024;
    render(form());
    choose(file({ size, arrayBuffer: async () => new ArrayBuffer(size) }));
    await waitFor(() => expect(input().value).toMatch(/^[0-9a-f]{64}$/));
    expect(request).not.toHaveBeenCalled();
  });
  it("rejects incomplete reads", async () => {
    render(form());
    choose(file({ size: 4 }));
    await screen.findByText(/Could not hash this file/);
    expect(apply().disabled).toBe(true);
    expect(request).not.toHaveBeenCalled();
  });
  it("keeps manual entry available when Web Crypto is unavailable", () => {
    vi.stubGlobal("crypto", {});
    render(form());
    choose(file());
    expect(screen.getByText(/Local hashing is unavailable/)).toBeTruthy();
    fireEvent.change(input(), { target: { value: abc } });
    fireEvent.click(apply());
    expect(request).toHaveBeenLastCalledWith(abc);
  });
  it.each([{ localFile: false }, { prevalence: true }, { onDigest: undefined },
    { blocked: true }, { customer: "other" }])("suppresses the picker for %j", options => {
    render(form(options));
    expect(screen.queryByText("Choose file")).toBeNull();
  });
  it.each(["Clear", "replace", "edit", "customer", "actor", "nvx_token", "pagehide", "tab"])(
    "discards stale file reads on %s", async action => {
      const { rerender } = render(form());
      let complete;
      const pending = new Promise(resolve => { complete = resolve; });
      choose(file({ name: "first.txt", arrayBuffer: () => pending }));
      expect(apply().disabled).toBe(true);
      if (action === "Clear") fireEvent.click(screen.getByText("Clear"));
      if (action === "replace") {
        choose(file({ size: 0, arrayBuffer: async () => new ArrayBuffer(0) }));
        await waitFor(() => expect(input().value).toMatch(/^e3b0c442/));
      }
      if (action === "edit") fireEvent.change(input(), { target: { value: "manual" } });
      if (action === "customer") act(() => bindServerTenant("other", { switchable: false }));
      if (action === "actor") { session.user.email = "second@lab.test"; rerender(form()); }
      if (action === "nvx_token") fireEvent(window, new StorageEvent("storage", { key: action }));
      if (action === "pagehide") fireEvent(window, new Event("pagehide"));
      if (action === "tab") rerender(form({ localFile: false }));
      await act(async () => complete(new TextEncoder().encode("abc").buffer));
      expect(screen.queryByText("first.txt")).toBeNull();
      expect(screen.queryByDisplayValue(abc)).toBeNull();
      if (action === "edit") expect(input().value).toBe("manual");
      if (action === "replace") expect(input().value).toMatch(/^e3b0c442/);
      expect(request.mock.calls.every(([hash]) => hash === "")).toBe(true);
    });
  it("discards a completed digest after a late clear", async () => {
    let resolve;
    const digest = vi.fn(() => new Promise(done => { resolve = done; }));
    vi.stubGlobal("crypto", { subtle: { digest } });
    render(form());
    choose(file());
    await waitFor(() => expect(digest).toHaveBeenCalledOnce());
    fireEvent.click(screen.getByText("Clear"));
    await act(async () => resolve(new ArrayBuffer(32)));
    expect(input().value).toBe("");
    expect(apply().disabled).toBe(true);
  });
});
