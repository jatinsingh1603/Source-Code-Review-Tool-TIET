import { describe, expect, it } from "vitest";
import { fireEvent, screen, waitFor, within } from "@testing-library/react";
import { ApiError } from "@/api/client";
import type { ProviderDefinition } from "@/api/types";
import ProvidersPage from "@/pages/ProvidersPage";
import { calls, renderPage, serveApi } from "./support/page";

const ROW = {
  id: "house",
  name: "house",
  kind: "openai-compatible",
  models: ["house-1"],
  default_model: "house-1",
  local: false,
  configured: true,
  endpoint: "https://llm.example.org/v1",
};
const OPTIONS = {
  presets: [{ id: "groq", name: "Groq", endpoint: "https://api.groq.com/openai/v1", model: null, key_refs: ["env:GROQ_API_KEY"] }],
  wires: [
    { id: "openai-chat", keyless: true },
    { id: "anthropic-messages", keyless: false },
  ],
  allowed_hosts: ["llm.example.org"],
  allowlist_key: "privacy.egress.provider_host_allowlist",
  key_refs: [],
};
const DEFINITION: ProviderDefinition = {
  id: "house",
  wire: "openai-chat",
  endpoint: "https://llm.example.org/v1",
  model: "house-1",
  enabled: true,
  trust_tier: "public",
  zero_retention: false,
  in_use: true,
  key_variable: "CODEKAVACH_PROVIDER_HOUSE_API_KEY",
  updated_at: "2026-12-20T10:00:00Z",
  updated_by: "admin",
};
const HEALTH = {
  id: "chk_1",
  provider: "house",
  kind: "health",
  ok: true,
  at: "2026-12-20T10:00:00Z",
  by: "ada",
  model: "house-1",
  latency_ms: 210,
  message: "ok",
};
const base = {
  "GET /providers": [ROW],
  "GET /providers/checks": [],
  "GET /providers/definitions": [DEFINITION],
  "GET /providers/definitions/options": OPTIONS,
};

const type = (box: HTMLElement, value: string) => fireEvent.change(box, { target: { value } });

describe("Providers an operator adds", () => {
  it("sends what the form says, and says what the server refuses and how to allow it", async () => {
    const sent: Record<string, unknown>[] = [];
    let refuse = true;
    await serveApi({
      ...base,
      "POST /providers/definitions": (body: Record<string, unknown>) => {
        sent.push(body);
        if (refuse) {
          const hint = 'add "llm.other.example" to privacy.egress.provider_host_allowlist';
          throw new ApiError(400, "endpoint_not_allowed", "This server may not send to llm.other.example.", { error: { hint } });
        }
        return { ...DEFINITION, keys_deleted: 0 };
      },
    });
    renderPage(<ProvidersPage />);
    fireEvent.click(await screen.findByRole("button", { name: "+ Add provider" }));
    const form = await screen.findByRole("dialog");
    const add = within(form).getByRole("button", { name: "Add provider" }) as HTMLButtonElement;
    type(await within(form).findByLabelText(/^Id/), "second");
    expect(add.disabled).toBe(true); // no address and no model yet
    type(within(form).getByLabelText(/^Endpoint/), "https://llm.other.example/v1");
    type(within(form).getByLabelText(/^Model/), "m-2");
    type(within(form).getByLabelText(/^Price per million input/), "2");
    type(within(form).getByLabelText(/^Price per million output/), "8");
    expect(within(form).getByText(/Otherwise the server reads CODEKAVACH_PROVIDER_SECOND_API_KEY/)).toBeTruthy();
    fireEvent.click(add);
    expect(await within(form).findByText(/To allow it, add "llm.other.example"/)).toBeTruthy();
    expect(sent[0]).toMatchObject({
      id: "second",
      wire: "openai-chat",
      endpoint: "https://llm.other.example/v1",
      model: "m-2",
      price_input_per_mtok: 2,
      price_output_per_mtok: 8,
      trust_tier: "public",
    });
    refuse = false;
    fireEvent.click(add);
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
  });

  it("asks for no address of a hosted service", async () => {
    await serveApi(base);
    renderPage(<ProvidersPage />);
    fireEvent.click(await screen.findByRole("button", { name: "+ Add provider" }));
    const form = await screen.findByRole("dialog");
    type(await within(form).findByLabelText("Service"), "preset:groq");
    expect(within(form).queryByLabelText(/^Endpoint/)).toBeNull();
    expect(within(form).getByText("Payloads are sent to https://api.groq.com/openai/v1.")).toBeTruthy();
    expect(within(form).getByText(/Otherwise the server reads GROQ_API_KEY/)).toBeTruthy();
    expect(within(form).queryByRole("option", { name: "No key" })).toBeNull();
  });

  it("changes and, asked twice, deletes a definition", async () => {
    let changed: Record<string, unknown> = {};
    await serveApi({
      ...base,
      "PUT /providers/definitions/house": (body: Record<string, unknown>) => {
        changed = body;
        return { ...DEFINITION, keys_deleted: 2 };
      },
      "DELETE /providers/definitions/house": { ok: true, keys_deleted: 0 },
    });
    renderPage(<ProvidersPage />);
    fireEvent.click(await screen.findByRole("button", { name: "Edit house" }));
    type(await screen.findByLabelText(/^Model/), "house-2");
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    expect(await screen.findByText(/Saved keys deleted: 2/)).toBeTruthy();
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    expect(changed).toMatchObject({ model: "house-2", endpoint: "https://llm.example.org/v1" });

    fireEvent.click(await screen.findByRole("button", { name: "Edit house" }));
    fireEvent.click(await screen.findByRole("button", { name: "Delete" }));
    expect(calls).not.toContain("DELETE /providers/definitions/house");
    // A double click on "Delete" must not confirm it: the button takes a second click after a moment.
    fireEvent.click(screen.getByRole("button", { name: "Delete for every organisation" }));
    expect(calls).not.toContain("DELETE /providers/definitions/house");
    await waitFor(
      () => {
        fireEvent.click(screen.getByRole("button", { name: "Delete for every organisation" }));
        expect(calls).toContain("DELETE /providers/definitions/house");
      },
      { timeout: 5000, interval: 500 },
    );
  });

  it("keeps what the form does not ask about, and sends plain http for a server of your own only", async () => {
    let changed: Record<string, unknown> = {};
    const terms = { operator: "House", hosting: "self", training: "no", retention_days: 0, checked: "2026-12-01", note: "Read with legal." };
    await serveApi({
      ...base,
      "GET /providers/definitions": [{ ...DEFINITION, trust_tier: "private", allow_insecure_http: true, terms }],
      "PUT /providers/definitions/house": (body: Record<string, unknown>) => {
        changed = body;
        return { ...DEFINITION, keys_deleted: 0 };
      },
    });
    renderPage(<ProvidersPage />);
    fireEvent.click(await screen.findByRole("button", { name: "Edit house" }));
    type(await screen.findByLabelText(/^Trust tier/), "public");
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    expect(changed).toMatchObject({ trust_tier: "public", allow_insecure_http: false, terms });
  });

  it("lets an operator reach a definition that the server does not use", async () => {
    await serveApi({ ...base, "GET /providers/definitions": [{ ...DEFINITION, in_use: false }] });
    renderPage(<ProvidersPage />);
    const unused = await screen.findByRole("region", { name: "Added here, not in use" });
    fireEvent.click(within(unused).getByRole("button", { name: "Edit house" }));
    expect(await screen.findByRole("button", { name: "Delete" })).toBeTruthy();
  });

  it("offers neither to somebody who does not run the server", async () => {
    await serveApi(base, "developer");
    renderPage(<ProvidersPage />);
    await screen.findByText("https://llm.example.org/v1");
    expect(screen.queryByRole("button", { name: "+ Add provider" })).toBeNull();
    expect(screen.queryByRole("button", { name: "Edit house" })).toBeNull();
    expect(calls).not.toContain("GET /providers/definitions");
  });
});

describe("Checks of a provider", () => {
  it("keeps the last health check and leads to its ledger entry", async () => {
    const entry = {
      seq: 7,
      at: HEALTH.at,
      provider: "house",
      model: "house-1",
      outcome: "sent",
      block_code: null,
      level: "L4",
      tokens_prompt: 900,
      tokens_completion: null,
      payload_hash: "a".repeat(64),
      entry_hash: "b".repeat(64),
      prev_hash: "c".repeat(64),
      payload: "def handler(request):",
    };
    await serveApi({ ...base, "GET /providers/checks": [HEALTH], "GET /providers/checks/chk_1/ledger": [entry] });
    renderPage(<ProvidersPage />);
    expect(await screen.findByText("Healthy · 210 ms")).toBeTruthy(); // before any click
    fireEvent.click(await screen.findByRole("button", { name: "Ledger entry" }));
    const dialog = await screen.findByRole("dialog");
    expect(await within(dialog).findByText("def handler(request):")).toBeTruthy();
    expect(within(dialog).getByText("7")).toBeTruthy();
  });

  it("runs the conformance checks and shows the stored result with the reason of each failure", async () => {
    const stored: unknown[] = [];
    await serveApi({
      ...base,
      "GET /providers/checks": () => [...stored],
      "POST /providers/house/conformance": () => {
        const run = {
          ...HEALTH,
          id: "chk_2",
          kind: "conformance",
          ok: false,
          passed: 4,
          failed: 1,
          skipped: 1,
          checks: [
            { id: "schema", status: "passed", reason: null },
            { id: "stand_ins", status: "failed", reason: "unknown_name" },
            { id: "usage", status: "skipped", reason: "not_reported" },
          ],
        };
        stored.push(run);
        return run;
      },
    });
    renderPage(<ProvidersPage />);
    fireEvent.click(await screen.findByRole("button", { name: "Run the conformance checks of house" }));
    expect(await screen.findByText("Names only what was sent: the answer names something that was not sent")).toBeTruthy();
    expect(screen.getByText("Reports the tokens used: not reported, so limits count estimates")).toBeTruthy();
    expect(screen.queryByText("Answers in the shape asked for: ")).toBeNull();
  });
});

describe("Provider selection", () => {
  it("shows the order the server tries and why a provider was passed over", async () => {
    await serveApi({
      ...base,
      "GET /providers/selection": {
        default: { provider: "groq", name: "Groq", reason: "no_key_available" },
        auto: {
          provider: "house",
          name: "House",
          fallback: null,
          tried: [
            { provider: "groq", name: "Groq", state: "skipped", reason: "remote_not_allowed" },
            { provider: "house", name: "House", state: "chosen", reason: null },
          ],
        },
        allow_remote: true,
        require_zero_retention: false,
      },
    });
    renderPage(<ProvidersPage />);
    const order = await screen.findByRole("list", { name: "Order in which providers are tried" });
    expect(within(order).getAllByRole("listitem").map((x) => x.textContent)).toEqual([
      "Groq · remote providers are not allowed",
      "House · used",
    ]);
    expect(screen.getByText("· no key")).toBeTruthy();
  });

  it("shows a cost only at a rate card somebody set", async () => {
    const month = new Date().toISOString().slice(0, 7);
    const use = { provider: "house", month, requests: 3, input_tokens: 1000, output_tokens: 500 };
    await serveApi({
      ...base,
      "GET /providers": [{ ...ROW, prices: { input_per_mtok: 2, output_per_mtok: 8 } }, { ...ROW, id: "free", name: "free" }],
      "GET /providers/usage": { month, usage: [{ ...use, cost_usd: 12.5 }, { ...use, provider: "free", cost_usd: null }] },
    });
    renderPage(<ProvidersPage />);
    expect(await screen.findByText("$2 in · $8 out, per million tokens")).toBeTruthy();
    expect(screen.getByText("No rate card")).toBeTruthy();
    expect(await screen.findByText(/\$12\.50/)).toBeTruthy();
    expect(screen.getAllByText(/\$\d+\.\d\d/)).toHaveLength(1);
  });
});
