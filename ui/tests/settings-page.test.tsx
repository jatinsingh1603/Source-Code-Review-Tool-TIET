import { fireEvent, screen, waitFor } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import SettingsPage from "@/pages/SettingsPage";
import { calls, renderPage, serveApi } from "./support/page";

const events = { scan_completed: { in_app: true }, critical_finding: { in_app: false }, privacy_blocked: { in_app: true } };

describe("Settings", () => {
  it("offers a switch for each event the server lists for this person, and stores it", async () => {
    const sent: unknown[] = [];
    await serveApi({
      "GET /me/notifications": { events },
      "PATCH /me/notifications": (body: unknown) => (sent.push(body), { events }),
    });
    renderPage(<SettingsPage />, "/settings");
    const critical = await screen.findByRole<HTMLInputElement>("checkbox", { name: "New Critical or High finding" });
    await waitFor(() => expect(critical.checked).toBe(false));
    expect(screen.queryByRole("checkbox", { name: "Ledger verification failed" })).toBeNull();
    fireEvent.click(critical);
    fireEvent.click(screen.getByRole("button", { name: /Save changes/ }));
    await waitFor(() =>
      expect(sent).toEqual([{ events: { scan_completed: { in_app: true }, critical_finding: { in_app: true }, privacy_blocked: { in_app: true } } }]),
    );
    // Nothing else was changed, so the account itself is not written.
    expect(calls).not.toContain("PATCH /me");
  });

  it("holds no control that cannot be used", async () => {
    await serveApi({ "GET /me/notifications": { events }, "GET /me/tokens": [] });
    renderPage(<SettingsPage />, "/settings");
    await screen.findByRole("checkbox", { name: "Scan completed" });
    expect(screen.queryByText(/Change photo|coming|e-mail\b/i)).toBeNull();
    const idle = [...document.querySelectorAll<HTMLInputElement>("button:disabled, select:disabled, option:disabled, input:disabled")];
    // The role and the user name are facts about the account, shown and not editable.
    expect(idle.map((e) => e.id)).toEqual(["st-r", "st-u"]);
  });
});
