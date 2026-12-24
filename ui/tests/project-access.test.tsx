import { describe, expect, it } from "vitest";
import { fireEvent, screen, waitFor } from "@testing-library/react";
import { ProjectAccessCard } from "@/components/ProjectAccessCard";
import { calls, renderPage, serveApi } from "./support/page";

const DEV = { id: "u_dev", username: "dev", display_name: "Devika", active: true, role: "developer" };
const LEAD = { id: "u_lead", username: "lead", display_name: "Leela", active: true, role: "admin" };

describe("who sees a project", () => {
  it("lets an administrator restrict it and choose its members", async () => {
    let access = { restricted: false, members: [] as (typeof DEV)[] };
    const set = (next: Partial<typeof access>) => (access = { ...access, ...next });
    const org = "GET /orgs/tenant_default/members";
    await serveApi({
      "GET /projects/p1/members": () => access,
      "PUT /projects/p1/access": (body: Record<string, unknown>) => set({ restricted: body.restricted === true }),
      "PUT /projects/p1/members/u_dev": () => set({ members: [DEV] }),
      "DELETE /projects/p1/members/u_dev": () => set({ members: [] }),
      [org]: [DEV, LEAD],
      "GET /auth/me": { id: "u1", username: "admin", role: "admin", tenant_id: "tenant_default", permissions: ["users:admin"] },
    });
    renderPage(<ProjectAccessCard projectId="p1" />);
    const restrict = await screen.findByRole("switch", { name: /Restrict to members/ });
    expect(calls).not.toContain(org);
    fireEvent.click(restrict);
    expect(await screen.findByText(/No members yet/)).toBeTruthy();
    // An administrator sees every project anyway, so only the developer is offered.
    await screen.findByRole("option", { name: "Devika (dev)" });
    expect(screen.queryByRole("option", { name: /Leela/ })).toBeNull();
    fireEvent.change(screen.getByLabelText("Add somebody"), { target: { value: "u_dev" } });
    fireEvent.click(screen.getByRole("button", { name: "Add" }));
    fireEvent.click(await screen.findByRole("button", { name: "Remove Devika" }));
    await waitFor(() => expect(screen.getByText(/No members yet/)).toBeTruthy());
  });

  it("tells everybody else, and offers them nothing to change", async () => {
    await serveApi({ "GET /projects/p1/members": { restricted: true, members: [DEV] } }, "viewer");
    renderPage(<ProjectAccessCard projectId="p1" />);
    expect(await screen.findByText(/Only its members/)).toBeTruthy();
    expect(screen.getByText("Devika")).toBeTruthy();
    expect(screen.queryByRole("switch")).toBeNull();
    expect(screen.queryByRole("button")).toBeNull();
  });
});
