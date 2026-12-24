import { afterEach, describe, expect, it, vi } from "vitest";
import { fireEvent, screen, waitFor } from "@testing-library/react";
import { api } from "@/api/client";
import { uploadArchive } from "@/api/endpoints";
import type { Intake } from "@/api/types";
import OnboardingPage from "@/pages/OnboardingPage";
import { calls, renderPage, serveApi } from "./support/page";

const intake = (change: Partial<Intake> = {}): Intake => ({
  path: { available: true, reason: null },
  git: { available: true, reason: null, hosts: ["git.example.com"] },
  github: { available: false, reason: "not_configured" },
  upload: { available: true, reason: null, max_bytes: 1024 * 1024, suffixes: [".zip", ".tar.gz"] },
  sample: { available: false, reason: "not_configured" },
  ...change,
});

const pick = (name: string, size: number) => {
  const file = new File(["x"], name);
  Object.defineProperty(file, "size", { value: size });
  fireEvent.change(screen.getByLabelText("Archive"), { target: { files: [file] } });
};

afterEach(() => vi.unstubAllGlobals());

describe("connecting a repository", () => {
  it("starts on the upload, and says why, for someone who may not use a folder of the server", async () => {
    await serveApi({ "GET /intake": intake({ path: { available: false, reason: "operator_only" } }) }, "developer");
    renderPage(<OnboardingPage />);
    expect((await screen.findByRole("radio", { name: /Archive upload/ })).getAttribute("aria-checked")).toBe("true");
    const path = screen.getByRole<HTMLButtonElement>("radio", { name: /Local path/ });
    expect(path.disabled).toBe(true);
    expect(path.textContent).toContain("Only an administrator of the server");
  });

  it("offers only the sources this server has", async () => {
    await serveApi({ "GET /intake": intake() });
    const page = renderPage(<OnboardingPage />);
    expect((await screen.findByRole("radio", { name: /Local path/ })).getAttribute("aria-checked")).toBe("true");
    expect(screen.queryByRole("radio", { name: /GitHub/ })).toBeNull();
    expect(screen.queryByText(/KavachBank/)).toBeNull();
    page.unmount();

    let made: Record<string, unknown> | undefined;
    await serveApi({
      "GET /intake": intake({ github: { available: true, reason: null }, path: { available: false, reason: "disabled" } }),
      "POST /projects": (body: Record<string, unknown>) => {
        made = body;
        return { id: "prj_1", name: "core", source: body.source };
      },
    });
    renderPage(<OnboardingPage />);
    fireEvent.click(await screen.findByRole("radio", { name: /GitHub/ }));
    expect(screen.queryByRole("radio", { name: /Local path/ })).toBeNull();
    fireEvent.change(screen.getByLabelText("GitHub repository"), { target: { value: "kavachbank/core" } });
    fireEvent.click(screen.getByRole("button", { name: "Continue" }));
    await waitFor(() => expect(made).toMatchObject({ name: "core", source: { type: "github", url: "kavachbank/core" } }));
  });

  it("refuses an archive over the server's own limit before anything is sent", async () => {
    await serveApi({ "GET /intake": intake() });
    renderPage(<OnboardingPage />);
    fireEvent.click(await screen.findByRole("radio", { name: /Archive upload.*up to 1 MB/ }));
    pick("big.zip", 3 * 1024 * 1024);
    fireEvent.click(screen.getByRole("button", { name: "Continue" }));
    expect(await screen.findByText(/The archive has 3 MB. This server accepts at most 1 MB./)).toBeTruthy();
    expect(calls).not.toContain("POST /projects");
  });

  it("shows the progress of an upload and cancels it, leaving no empty project", async () => {
    await serveApi({ "GET /intake": intake(), "POST /projects": { id: "prj_1", name: "app", source: { type: "upload" } }, "DELETE /projects/prj_1": null });
    renderPage(<OnboardingPage />);
    fireEvent.click(await screen.findByRole("radio", { name: /Archive upload/ }));
    pick("app.zip", 1000);
    fireEvent.click(screen.getByRole("button", { name: "Continue" }));
    expect(await screen.findByRole("progressbar", { name: "Upload progress" })).toBeTruthy();
    fireEvent.click(await screen.findByRole("button", { name: "Cancel upload" }));
    expect(await screen.findByText("Upload cancelled")).toBeTruthy();
    await waitFor(() => expect(calls).toContain("DELETE /projects/prj_1"));
    expect(calls).not.toContain("POST /projects/prj_1/upload");
    expect(screen.queryByRole("progressbar")).toBeNull();
  });
});

describe("the upload request", () => {
  it("carries the session's headers and is aborted by its signal", async () => {
    const sent: { headers: Record<string, string>; aborted: boolean } = { headers: {}, aborted: false };
    class FakeXhr {
      upload = {};
      onabort: () => void = () => {};
      open() {}
      setRequestHeader(name: string, value: string) {
        sent.headers[name] = value;
      }
      send() {}
      abort() {
        sent.aborted = true;
        this.onabort();
      }
    }
    vi.stubGlobal("XMLHttpRequest", FakeXhr);
    api.setMockHandler(null);
    api.setToken("tok");
    document.cookie = "ck_csrf=c1";
    const control = new AbortController();
    const done = uploadArchive("p1", new File(["x"], "a.zip"), () => {}, control.signal);
    control.abort();
    await expect(done).rejects.toMatchObject({ name: "AbortError" });
    expect(sent).toEqual({ headers: { Authorization: "Bearer tok", "X-CSRF-Token": "c1" }, aborted: true });
    document.cookie = "ck_csrf=; max-age=0";
    api.setToken(null);
  });
});
