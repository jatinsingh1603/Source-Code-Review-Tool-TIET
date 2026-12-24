import { describe, expect, it } from "vitest";
import { screen } from "@testing-library/react";
import { RequireAuth } from "@/app/session";
import AdminPage, { TenantsCard } from "@/pages/AdminPage";
import { calls, renderPage, serveApi } from "./support/page";

/** What the server tells the administrator of an organisation other than the default one. */
const lead = {
  id: "usr_lead",
  username: "lead",
  role: "admin",
  tenant_id: "tenant_acme",
  operator: false,
  permissions: ["read", "project:write", "report:read", "audit:read", "users:admin"],
};
const acme = { id: "tenant_acme", name: "Acme", slug: "acme", vault_key_custody: "operator", role: "admin" };

const retention = { scans: 2, audit_retention_days: 365, scans_bytes: 10, uploads_bytes: 0, database_bytes: null };

describe("Admin for an organisation that does not run the server", () => {
  it("offers no server-wide action and asks for no server check", async () => {
    await serveApi({ "GET /auth/me": lead, "GET /me": lead, "GET /users": [lead], "GET /retention": retention });
    renderPage(<RequireAuth><AdminPage /></RequireAuth>, "/admin", "/admin");
    await screen.findByLabelText("Role of lead", {}, { timeout: 10_000 });
    await screen.findByText(/Scans kept/);
    expect(calls).not.toContain("GET /system/health"); // the server would refuse and audit it
    expect(screen.queryByRole("button", { name: "Apply now" })).toBeNull();
  });

  it("lists the organisation without the form that adds one", async () => {
    await serveApi({ "GET /auth/me": lead, "GET /me": lead, "GET /orgs": [acme] });
    renderPage(<RequireAuth><TenantsCard /></RequireAuth>);
    expect(await screen.findByText("Acme")).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Add organisation" })).toBeNull();
  });

  it("opens the first section for an address that names none", async () => {
    await serveApi({ "GET /auth/me": lead, "GET /me": lead, "GET /users": [lead], "GET /retention": retention });
    renderPage(<RequireAuth><AdminPage /></RequireAuth>, "/admin/nothing", "/admin/:tab?");
    expect(await screen.findByLabelText("Role of lead", {}, { timeout: 10_000 })).toBeTruthy();
    expect(screen.getByRole("tab", { name: "Users and roles" }).getAttribute("aria-selected")).toBe("true");
  });

  it("does not let the operator set a role held in another organisation", async () => {
    const root = { ...lead, id: "usr_root", username: "root", tenant_id: "tenant_default", operator: true };
    const me = { ...root, permissions: [...root.permissions, "settings:write"] };
    await serveApi({ "GET /auth/me": me, "GET /me": me, "GET /users": [me, lead], "GET /retention": retention });
    renderPage(<RequireAuth><AdminPage /></RequireAuth>, "/admin", "/admin");
    const role = (await screen.findByLabelText("Role of lead", {}, { timeout: 10_000 })) as HTMLSelectElement;
    expect(role.disabled).toBe(true);
    expect(role.title).toContain("another organisation");
    expect(await screen.findByRole("button", { name: "Apply now" })).toBeTruthy();
  });
});
