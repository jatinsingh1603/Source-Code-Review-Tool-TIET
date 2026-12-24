import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { api } from "@/api/client";
import type { Finding, Scan } from "@/api/types";
import FindingDetailPage from "@/pages/FindingDetailPage";
import FindingsPage from "@/pages/FindingsPage";
import { calls, renderPage, serveApi } from "./support/page";

const people = [
  { username: "asha", display_name: "Asha Rao" },
  { username: "vik", display_name: "vik" },
];

async function openFinding(): Promise<Finding> {
  await serveApi();
  const scan = (await api.get<Scan[]>("/scans")).find((s) => s.status === "completed")!;
  return (await api.get<Finding[]>(`/scans/${scan.id}/findings`)).find((f) => f.status === "open")!;
}

describe("assigning findings", () => {
  it("lets a developer choose among the reviewers the server lists, never type a name", async () => {
    const f = await openFinding();
    const sent: unknown[] = [];
    await serveApi(
      { "GET /users/assignable": people, [`PATCH /findings/${f.id}`]: (body: unknown) => (sent.push(body), { ...f, assignee: "asha" }) },
      "developer",
    );
    renderPage(<FindingDetailPage />, `/findings/${f.id}`, "/findings/:id");
    fireEvent.click(await screen.findByRole("button", { name: "Assign" }));
    const dialog = within(await screen.findByRole("dialog"));
    expect(dialog.queryByRole("textbox")).toBeNull();
    const select = dialog.getByRole<HTMLSelectElement>("combobox");
    await waitFor(() => expect(within(select).getAllByRole("option").map((o) => o.textContent)).toEqual(["Choose a person", "Asha Rao (asha)", "vik", "Nobody (unassign)"]));
    fireEvent.change(select, { target: { value: "asha" } });
    fireEvent.click(dialog.getByRole("button", { name: "Assign" }));
    await waitFor(() => expect(sent).toEqual([{ assignee: "asha" }]));
    expect(calls).not.toContain("GET /users");
  });

  it("assigns a selection in one request, shows why it was refused, and can take an assignment away", async () => {
    const f = await openFinding();
    const sent: Record<string, unknown>[] = [];
    await serveApi({
      "GET /users/assignable": people,
      "POST /findings/bulk": (body: Record<string, unknown>) => {
        sent.push(body);
        if (sent.length === 1) throw new Error("The assignee is not an active reviewer of this organisation.");
        return { requested: 1, changed: 1 };
      },
    });
    renderPage(<FindingsPage />, `/findings?scan=${f.scan_id}`);
    const choose = async (value: string, button: string) => {
      fireEvent.click((await screen.findAllByRole("checkbox", { name: /^Select (?!all)/ }))[0]!);
      fireEvent.click(await screen.findByRole("button", { name: "Assign" }));
      const dialog = within(await screen.findByRole("dialog"));
      await dialog.findByRole("option", { name: /Asha/ });
      fireEvent.change(dialog.getByRole("combobox"), { target: { value } });
      fireEvent.click(dialog.getByRole("button", { name: button }));
    };
    await choose("vik", "Assign");
    expect(await screen.findByText(/not an active reviewer/)).toBeTruthy();
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    await choose(" ", "Unassign");
    await waitFor(() => expect(sent).toHaveLength(2));
    expect(sent[0]).toMatchObject({ assignee: "vik" });
    expect(sent[1]).toMatchObject({ assignee: "" });
    expect(calls.filter((c) => c.startsWith("PATCH"))).toEqual([]);
  });
});
