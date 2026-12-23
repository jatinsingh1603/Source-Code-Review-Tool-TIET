import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { api, ApiClient, base64Utf8 } from "@/api/client";
import { VaultPassphrasePrompt } from "@/app/VaultPassphrasePrompt";
import { Dialog } from "@/components/ui";

const HEADER = "X-CodeKavach-Vault-Passphrase";
const SECRET = "naïve plum 雪 orchard";

/** A server whose scans open with SECRET only. */
function sealedServer() {
  const seen: (string | undefined)[] = [];
  const fetchImpl = vi.fn(async (_url: string, init: RequestInit) => {
    const given = (init.headers as Record<string, string>)[HEADER];
    seen.push(given);
    const code =
      given === undefined ? "vault_passphrase_required" : given === base64Utf8(SECRET) ? null : "vault_passphrase_wrong";
    return new Response(JSON.stringify(code ? { error: { code, message: code } } : { ok: true }), {
      status: code ? 409 : 200,
      headers: { "Content-Type": "application/json" },
    });
  });
  return { seen, fetchImpl: fetchImpl as unknown as typeof fetch };
}

describe("ApiClient with an organisation's own vault passphrase", () => {
  it("encodes the UTF-8 bytes", () => {
    expect(new TextDecoder().decode(Uint8Array.from(atob(base64Utf8(SECRET)), (c) => c.charCodeAt(0)))).toBe(SECRET);
  });

  it("asks once for requests refused together, asks again when wrong, and forgets at sign-out", async () => {
    const { seen, fetchImpl } = sealedServer();
    const client = new ApiClient(fetchImpl, null);
    client.setToken("tok");
    const answers = ["not the passphrase", SECRET];
    const ask = vi.fn(async () => answers.shift() ?? null);
    client.onVaultPassphraseNeeded(ask);
    await Promise.all([client.get("/scans/s/ledger/1"), client.get("/scans/s/ledger/2")]);
    expect(ask.mock.calls).toEqual([[{ starting: false, wrong: false }], [{ starting: false, wrong: true }]]);
    await client.get("/scans/s/ledger/3");
    expect(ask).toHaveBeenCalledTimes(2);
    client.setToken(null);
    await expect(client.post("/projects/p/scans", {})).rejects.toMatchObject({ code: "vault_passphrase_required" });
    expect(ask).toHaveBeenLastCalledWith({ starting: true, wrong: false });
    expect(seen.at(-1)).toBeUndefined();
    const stored = JSON.stringify({ ...sessionStorage, ...localStorage });
    expect(stored).not.toContain(SECRET);
    expect(stored).not.toContain(base64Utf8(SECRET));
  });
});

describe("the passphrase prompt", () => {
  beforeEach(() => api.setMockHandler(null));
  afterEach(() => {
    cleanup();
    vi.unstubAllGlobals();
  });

  it("asks twice for the passphrase of a new scan and then starts it", async () => {
    const { fetchImpl } = sealedServer();
    const client = vi.spyOn(api, "onVaultPassphraseNeeded");
    render(<VaultPassphrasePrompt />);
    const own = new ApiClient(fetchImpl, null);
    own.onVaultPassphraseNeeded(client.mock.calls[0]![0]);
    const started = own.post("/projects/p/scans", {});
    const first = await screen.findByLabelText("Passphrase");
    expect((first as HTMLInputElement).type).toBe("password");
    const go = () => fireEvent.submit(first.closest("form")!);
    fireEvent.change(first, { target: { value: "short" } });
    go();
    expect(screen.getByRole("alert").textContent).toContain("12 characters");
    fireEvent.change(first, { target: { value: SECRET } });
    go();
    expect(screen.getByRole("alert").textContent).toContain("not the same");
    fireEvent.change(screen.getByLabelText("Passphrase again"), { target: { value: SECRET } });
    go();
    await expect(started).resolves.toEqual({ ok: true });
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
  });

  it("closes alone on Escape and leaves the request refused", async () => {
    const { fetchImpl } = sealedServer();
    const client = vi.spyOn(api, "onVaultPassphraseNeeded");
    client.mockClear();
    const closeLaunch = vi.fn();
    render(
      <>
        <Dialog open onClose={closeLaunch} title="Start a scan" />
        <VaultPassphrasePrompt />
      </>,
    );
    const own = new ApiClient(fetchImpl, null);
    own.onVaultPassphraseNeeded(client.mock.calls[0]![0]);
    const refused = expect(own.get("/scans/s/ledger/1")).rejects.toMatchObject({ code: "vault_passphrase_required" });
    await screen.findByText("Vault passphrase");
    expect(screen.queryByLabelText("Passphrase again")).toBeNull();
    fireEvent.keyDown(document, { key: "Escape" });
    await refused;
    expect(closeLaunch).not.toHaveBeenCalled();
    fireEvent.keyDown(document, { key: "Escape" });
    expect(closeLaunch).toHaveBeenCalledTimes(1);
  });
});
