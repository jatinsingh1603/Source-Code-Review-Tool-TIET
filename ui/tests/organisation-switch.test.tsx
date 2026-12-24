import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { api, ApiClient, ApiError } from "@/api/client";
import { subscribeScanEvents } from "@/api/events";
import { useProjects } from "@/api/queries";
import { ProjectProvider } from "@/app/project-context";
import { SessionProvider, useSession } from "@/app/session";
import { AppShell } from "@/components/layout/AppShell";
import { ToastProvider } from "@/components/ui";
import { TenantsCard } from "@/pages/AdminPage";
import { renderPage, serveApi } from "./support/page";

const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
const sentTenant = (call: unknown[]) => (call[1] as { headers: Record<string, string> }).headers["X-CodeKavach-Tenant"];

const ORGS = [
  { id: "tenant_default", name: "Default", slug: "default", role: "admin" as const },
  { id: "tenant_acme", name: "Acme", slug: "acme", role: "developer" as const },
];

describe("the organisation a request names", () => {
  it("goes with every request, download, upload and event stream, and ends with the session", async () => {
    const send = vi.fn(async () => json([]));
    const client = new ApiClient(send as unknown as typeof fetch, null);
    await client.get("/projects");
    expect(sentTenant(send.mock.calls[0]!)).toBeUndefined();
    client.setOrganisation("tenant_acme");
    await client.get("/projects");
    await client.post("/scans/s1/sync");
    expect(send.mock.calls.slice(1).map(sentTenant)).toEqual(["tenant_acme", "tenant_acme"]);
    expect(client.changeHeaders()["X-CodeKavach-Tenant"]).toBe("tenant_acme");
    client.forgetSession();
    expect(client.scopeHeaders()).toEqual({});
  });

  it("is on the live scan stream too", async () => {
    const stream = vi.fn(async () => new Response(null, { status: 404 }));
    vi.stubGlobal("fetch", stream);
    api.setMockHandler(null);
    api.setOrganisation("tenant_acme");
    const stop = subscribeScanEvents("s1", { onEvent: () => undefined });
    await waitFor(() => expect(stream).toHaveBeenCalled());
    expect(sentTenant(stream.mock.calls[0]!)).toBe("tenant_acme");
    stop();
    api.setOrganisation(null);
    vi.unstubAllGlobals();
  });

  it("forgets the vault passphrase of the organisation that is left", async () => {
    const send = vi.fn(async (_url: string, init: RequestInit) =>
      (init.headers as Record<string, string>)["X-CodeKavach-Vault-Passphrase"] ? json({}) : json({ error: { code: "vault_passphrase_required", message: "needed" } }, 409),
    );
    const client = new ApiClient(send as unknown as typeof fetch, null);
    const ask = vi.fn(async () => "synthetic words");
    client.onVaultPassphraseNeeded(ask);
    await client.get("/scans/s1/ledger/1");
    client.setOrganisation("tenant_acme");
    await client.get("/scans/s2/ledger/1");
    expect(ask).toHaveBeenCalledTimes(2);
  });

  it("is dropped when the server says the membership ended", async () => {
    const send = vi.fn(async () => json({ error: { code: "tenant_forbidden", message: "you are not a member of that tenant" } }, 403));
    const client = new ApiClient(send as unknown as typeof fetch, null);
    const lost = vi.fn();
    client.onOrganisationLost(lost);
    client.setOrganisation("tenant_acme");
    await expect(client.get("/projects")).rejects.toBeInstanceOf(ApiError);
    expect(client.getOrganisation()).toBeNull();
    expect(lost).toHaveBeenCalledTimes(1);
  });
});

function Projects() {
  const { user } = useSession();
  const names = useProjects().data?.map((p) => p.name) ?? [];
  return user ? <p data-testid="projects">{names.join(", ")}</p> : null;
}

describe("the organisation switcher", () => {
  let organisations = ORGS;
  beforeEach(async () => {
    organisations = ORGS;
    const here = () => api.getOrganisation() ?? "tenant_default";
    const project = (name: string) => ({ id: `p-${name}`, name, source_type: "upload", created_at: "2026-12-01T00:00:00Z" });
    await serveApi({
      "GET /auth/me": () => ({ id: "u1", username: "asha", role: organisations.find((o) => o.id === here())!.role, tenant_id: here(), organisations }),
      // Each organisation has a name of its own on its reports.
      "GET /settings": () => ({ org_name: here() === "tenant_acme" ? "Acme Ltd" : "Bank" }),
      "GET /projects": () => [project(here() === "tenant_acme" ? "Acme portal" : "Bank core")],
    });
  });
  afterEach(() => api.setOrganisation(null));

  const show = () => {
    // The app keeps what it read for a while; a switch must not show it again.
    const cache = new QueryClient({ defaultOptions: { queries: { retry: false, staleTime: 60_000 } } });
    render(
      <QueryClientProvider client={cache}>
        <MemoryRouter initialEntries={["/projects?scan=s-of-the-bank"]}>
          <ToastProvider>
            <SessionProvider>
              <ProjectProvider>
                <Routes>
                  <Route element={<AppShell />}>
                    <Route path="*" element={<Projects />} />
                  </Route>
                </Routes>
              </ProjectProvider>
            </SessionProvider>
          </ToastProvider>
        </MemoryRouter>
      </QueryClientProvider>,
    );
  };

  it("shows the other organisation's projects and nothing of the one that was left", async () => {
    show();
    await waitFor(() => expect(screen.getByTestId("projects").textContent).toBe("Bank core"));
    fireEvent.click(await screen.findByRole("button", { name: /^Organisation:/ }));
    fireEvent.click(await screen.findByRole("option", { name: /Acme/ }));
    await waitFor(() => expect(screen.getByTestId("projects").textContent).toBe("Acme portal"));
    expect(api.getOrganisation()).toBe("tenant_acme");
    expect(screen.queryByText("Bank core")).toBeNull();
    expect(await screen.findByRole("button", { name: "Organisation: Acme" })).toBeTruthy();
    // The way back carries the name of the organisation it leads to, not of this one.
    fireEvent.click(await screen.findByRole("button", { name: /^Organisation:/ }));
    expect((await screen.findAllByRole("option")).map((o) => o.firstChild?.textContent)).toEqual(["Default", "Acme"]);
  });

  it("is not there for somebody who belongs to one organisation", async () => {
    organisations = ORGS.slice(0, 1);
    show();
    await waitFor(() => expect(screen.getByTestId("projects").textContent).toBe("Bank core"));
    expect(screen.queryByRole("button", { name: /^Organisation:/ })).toBeNull();
  });
});

describe("the members of an organisation", () => {
  it("are added, given another role and removed", async () => {
    const me = { id: "u1", username: "root", role: "admin", tenant_id: "tenant_default", operator: true, permissions: ["read", "users:admin", "settings:write"] };
    const acme = { ...ORGS[1], role: "admin", vault_key_custody: "operator" };
    let members = [{ id: "u1", username: "root", display_name: "Root", active: true, role: "admin" }];
    const sent: unknown[] = [];
    const vik = { id: "u2", username: "vik", display_name: "Vik", active: true, role: "viewer" };
    await serveApi({
      "GET /auth/me": me,
      "GET /orgs": [acme],
      "GET /users": [me, vik],
      "GET /orgs/tenant_acme/members": () => members,
      "PUT /orgs/tenant_acme/members/u2": (body: { role: string }) => {
        sent.push(body.role);
        members = [...members.filter((m) => m.id !== "u2"), { ...vik, role: body.role }];
        return {};
      },
      "DELETE /orgs/tenant_acme/members/u2": () => (sent.push("removed"), (members = members.filter((m) => m.id !== "u2")), { ok: true }),
    });
    renderPage(<TenantsCard />);
    fireEvent.click(await screen.findByRole("button", { name: "Members of Acme" }));
    const dialog = within(await screen.findByRole("dialog"));
    expect((await dialog.findByLabelText<HTMLSelectElement>("Role of Root in this organisation")).disabled).toBe(true);
    await dialog.findByRole("option", { name: "Vik (vik)" });
    fireEvent.change(dialog.getByLabelText("Account"), { target: { value: "u2" } });
    fireEvent.click(dialog.getByRole("button", { name: "Add member" }));
    fireEvent.change(await dialog.findByLabelText("Role of Vik in this organisation"), { target: { value: "auditor" } });
    await waitFor(() => expect(sent).toEqual(["developer", "auditor"]));
    await waitFor(() => expect(dialog.getByLabelText<HTMLSelectElement>("Role of Vik in this organisation").value).toBe("auditor"));
    fireEvent.click(dialog.getByRole("button", { name: "Remove Vik" }));
    fireEvent.click(dialog.getByRole("button", { name: "Remove now" }));
    await waitFor(() => expect(dialog.queryByLabelText("Role of Vik in this organisation")).toBeNull());
    expect(sent).toEqual(["developer", "auditor", "removed"]);
  });
});
