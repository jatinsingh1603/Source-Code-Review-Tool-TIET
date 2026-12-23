import { describe, expect, it } from "vitest";
import { fireEvent, screen, waitFor } from "@testing-library/react";
import { SealedKeys, TenantsCard } from "@/pages/AdminPage";
import { calls, renderPage, serveApi } from "./support/page";

const TARGETS = [
  { id: "anthropic", name: "Anthropic", default_model: null },
  { id: "openai", name: "OpenAI", default_model: null },
];

describe("Admin organisations and sealed provider keys", () => {
  it("lists organisations and adds one", async () => {
    const created: Record<string, unknown>[] = [];
    await serveApi({
      "GET /orgs": [{ id: "tenant_default", name: "Default", slug: "default", vault_key_custody: "operator", role: "admin" }],
      "POST /orgs": (body: Record<string, unknown>) => {
        created.push(body);
        return { id: "tenant_x", name: body.name, slug: body.slug, vault_key_custody: "operator", role: "admin" };
      },
    });
    renderPage(<TenantsCard />);
    expect(await screen.findByText("Default")).toBeTruthy();
    const add = (await screen.findByRole("button", { name: "Add organisation" })) as HTMLButtonElement;
    expect(add.disabled).toBe(true);
    fireEvent.change(screen.getByLabelText("Name"), { target: { value: "Acme" } });
    fireEvent.change(screen.getByLabelText(/Short name/), { target: { value: "Acme!" } });
    expect(add.disabled).toBe(true); // an invalid short name is refused in the browser
    fireEvent.change(screen.getByLabelText(/Short name/), { target: { value: "acme" } });
    fireEvent.click(add);
    await waitFor(() => expect(created).toEqual([{ name: "Acme", slug: "acme" }]));
  });

  it("saves a key and shows only its fingerprint", async () => {
    const sent: Record<string, unknown>[] = [];
    await serveApi({
      "GET /providers/keys/targets": TARGETS,
      "GET /providers/keys": [{ provider_id: "anthropic", key_stored: true, key_fingerprint: "0123456789abcdef" }],
      "PUT /providers/openai/key": (body: Record<string, unknown>) => {
        sent.push(body);
        return { provider_id: "openai", key_stored: true, key_fingerprint: "fedcba9876543210" };
      },
    });
    renderPage(<SealedKeys />);
    expect(await screen.findByText("fingerprint 0123456789abcdef")).toBeTruthy();
    await screen.findByRole("option", { name: "OpenAI" });
    fireEvent.change(screen.getByLabelText("Provider"), { target: { value: "openai" } });
    const field = screen.getByLabelText(/API key/) as HTMLInputElement;
    expect(field.type).toBe("password");
    fireEvent.change(field, { target: { value: "sk-test-12345" } });
    const save = screen.getByRole("button", { name: "Save key" }) as HTMLButtonElement;
    expect(save.disabled).toBe(true); // OpenAI has no default model
    fireEvent.change(screen.getByLabelText(/^Model/), { target: { value: "gpt-synthetic" } });
    fireEvent.click(save);
    await waitFor(() => expect(sent).toEqual([{ api_key: "sk-test-12345", model: "gpt-synthetic" }]));
    await waitFor(() => expect(field.value).toBe(""));
    expect(calls).toContain("PUT /providers/openai/key");
  });

  it("deletes a key only after a confirmation", async () => {
    await serveApi({
      "GET /providers/keys/targets": TARGETS,
      "GET /providers/keys": [{ provider_id: "anthropic", key_stored: true, key_fingerprint: "0123456789abcdef" }],
      "DELETE /providers/anthropic/key": { ok: true },
    });
    renderPage(<SealedKeys />);
    fireEvent.click(await screen.findByRole("button", { name: /^Delete the key for/ }));
    expect(await screen.findByText("Delete this key?")).toBeTruthy();
    expect(calls).not.toContain("DELETE /providers/anthropic/key");
    fireEvent.click(screen.getByRole("button", { name: "Delete key" }));
    await waitFor(() => expect(calls).toContain("DELETE /providers/anthropic/key"));
  });
});
