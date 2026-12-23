import { describe, expect, it } from "vitest";
import { fireEvent, screen, waitFor } from "@testing-library/react";
import ProvidersPage from "@/pages/ProvidersPage";
import { renderPage, serveApi } from "./support/page";

const ROW = {
  id: "own",
  name: "own",
  kind: "openai",
  models: ["a-1", "b-2"],
  default_model: "a-1",
  local: false,
  configured: true,
  key_refs: ["env:OPENAI_API_KEY"],
  wire: "OpenAI Responses API",
  endpoint: "https://api.openai.com/v1",
};

describe("Providers page", () => {
  it("shows the wire format and the models the server reports", async () => {
    await serveApi({ "GET /providers": [ROW] });
    renderPage(<ProvidersPage />);
    expect(await screen.findByText("wire: OpenAI Responses API")).toBeTruthy();
    expect(screen.getByText("a-1 · b-2")).toBeTruthy();
  });

  it("names an intermediary and terms nobody has read", async () => {
    const note = "Intermediary: Gate receives every payload in addition to the vendor of the model.";
    const terms = { operator: "Gate", aggregator: true, verified: false, docs_url: null, checked: null };
    await serveApi({ "GET /providers": [{ ...ROW, retention_note: note, terms }] });
    renderPage(<ProvidersPage />);
    expect(await screen.findByText(note)).toBeTruthy();
    expect(screen.getByText("Intermediary")).toBeTruthy();
    expect(screen.getByText("Terms not verified")).toBeTruthy();
  });

  it("says how to enable a built-in provider that has no key to miss", async () => {
    const hint = "set OLLAMA_HOST to the address of the server and CODEKAVACH_OLLAMA_MODEL to a model it has pulled";
    await serveApi({
      "GET /providers": [{ ...ROW, id: "ollama", name: "Ollama", configured: false, key_refs: [], models: [], hint }],
    });
    renderPage(<ProvidersPage />);
    expect(await screen.findByText(`To use this provider, ${hint}.`)).toBeTruthy();
    expect(screen.getByText("Not configured")).toBeTruthy();
    expect(screen.queryByText("Key missing")).toBeNull();
  });

  it("says when the organisation's own key is used, and when it cannot be opened", async () => {
    const own = { ...ROW, key_refs: [], sealed_key: "set" };
    await serveApi({ "GET /providers": [own, { ...own, id: "lost", name: "lost", configured: false, sealed_key: "error" }] });
    renderPage(<ProvidersPage />);
    expect(await screen.findByText("Saved for this organisation")).toBeTruthy();
    expect(screen.getByText("Key unreadable")).toBeTruthy();
  });

  it("shows what to change after a failed check, not only that it failed", async () => {
    const hint = "use a model it offers (llm.providers.own.model, or --model)";
    const answer = { ok: false, latency_ms: 5, model: "a-1", message: "model_not_found", hint };
    await serveApi({ "GET /providers": [ROW], "POST /providers/own/test": answer });
    renderPage(<ProvidersPage />);
    await screen.findByText("wire: OpenAI Responses API");
    const button = screen.getByRole("button", { name: "Run health checks" }) as HTMLButtonElement;
    await waitFor(() => expect(button.disabled).toBe(false)); // the session is loaded
    fireEvent.click(button);
    expect(await screen.findByText(`The check failed: ${hint}.`)).toBeTruthy();
  });
});
