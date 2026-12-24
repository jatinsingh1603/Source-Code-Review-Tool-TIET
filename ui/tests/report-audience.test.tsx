import { fireEvent, screen, waitFor } from "@testing-library/react";
import { beforeAll, describe, expect, it, vi } from "vitest";
import { api } from "@/api/client";
import type { Scan } from "@/api/types";
import ReportsPage from "@/pages/ReportsPage";
import { renderPage, serveApi } from "./support/page";

beforeAll(() => {
  URL.createObjectURL ??= () => "blob:x";
  URL.revokeObjectURL ??= () => {};
});

describe("the audience of a report", () => {
  it("chooses the sections and the formats, and is asked for with every file", async () => {
    vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => {});
    await serveApi();
    const scan = (await api.get<Scan[]>("/scans")).find((s) => s.status === "completed")!;
    const files: unknown[] = [];
    const path = `GET /scans/${scan.id}/reports`;
    await serveApi({
      [path]: (_: unknown, query: { audience?: string }) =>
        query.audience === "executive"
          ? { formats: [{ format: "pdf", available: true }], sections: ["Executive summary", "Remediation roadmap"] }
          : { formats: [{ format: "pdf", available: true }, { format: "sarif", available: true }], sections: ["Executive summary", "Detailed findings"] },
      [`${path}/pdf`]: (_: unknown, query: unknown) => (files.push(query), new Blob(["x"])),
    });
    renderPage(<ReportsPage />, `/reports?scan=${scan.id}`);
    await screen.findByText("Detailed findings");
    expect((await screen.findByRole("button", { name: "Technical" })).getAttribute("aria-pressed")).toBe("true");
    expect(await screen.findByRole("button", { name: "SARIF" })).toBeTruthy();

    fireEvent.click(await screen.findByRole("button", { name: "Executive" }));
    await waitFor(() => expect(screen.queryByText("Detailed findings")).toBeNull());
    await screen.findByText("Remediation roadmap", { selector: "li" });
    // The data exports are the same for every reader.
    expect(screen.queryByRole("button", { name: "SARIF" })).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Generate report" }));
    await waitFor(() => expect(files).toEqual([{ audience: "executive" }]));
  });
});

describe("the public key of the signatures", () => {
  it("is downloaded as a file, and its id is shown for comparison", async () => {
    vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => {});
    const saved: Blob[] = [];
    vi.spyOn(URL, "createObjectURL").mockImplementation((blob) => (saved.push(blob as Blob), "blob:x"));
    const pem = "-----BEGIN PUBLIC KEY-----\nabc\n-----END PUBLIC KEY-----\n";
    await serveApi({ "GET /report-signing-key": { algorithm: "ed25519", key_id: "ab12", public_key: pem } });
    renderPage(<ReportsPage />, "/reports");
    fireEvent.click(await screen.findByRole("button", { name: "Public key" }));
    expect(await screen.findByText("Key id ab12")).toBeTruthy();
    expect(saved.map((blob) => blob.size)).toEqual([pem.length]);
  });
});
