import { afterEach, describe, expect, it, vi } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import { api } from "@/api/client";
import { endpoints } from "@/api/endpoints";
import { GoogleSignIn, OidcSignIn } from "@/components/GoogleSignIn";

const noop = () => undefined;
const off = { google: { enabled: false }, oidc: { enabled: false, name: null } };

function show() {
  return render(
    <>
      <GoogleSignIn onSignedIn={noop} onError={noop} />
      <OidcSignIn />
    </>,
  );
}

describe("single sign-on links on a real server", () => {
  afterEach(() => vi.restoreAllMocks());

  it("links to the server's Google sign-in when the server has it switched on", async () => {
    vi.spyOn(api, "isMock", "get").mockReturnValue(false);
    vi.spyOn(endpoints, "authProviders").mockResolvedValue({ ...off, google: { enabled: true } });
    show();
    const link = await screen.findByTestId("google-sign-in");
    expect(link.getAttribute("href")).toBe("/api/v1/auth/google/login");
    expect(link.textContent).toContain("Sign in with Google");
    expect(screen.queryByTestId("oidc-sign-in")).toBeNull();
  });

  it("names the organisation's provider when OpenID Connect is switched on", async () => {
    vi.spyOn(api, "isMock", "get").mockReturnValue(false);
    vi.spyOn(endpoints, "authProviders").mockResolvedValue({
      ...off,
      oidc: { enabled: true, name: "Example ID" },
    });
    show();
    const link = await screen.findByTestId("oidc-sign-in");
    expect(link.getAttribute("href")).toBe("/api/v1/auth/oidc/login");
    expect(link.textContent).toContain("Sign in with Example ID");
    expect(screen.queryByTestId("google-sign-in")).toBeNull();
  });

  it.each([off, null])("shows nothing when the server answers %j", async (answer) => {
    vi.spyOn(api, "isMock", "get").mockReturnValue(false);
    const asked = vi.spyOn(endpoints, "authProviders").mockResolvedValue(answer);
    const { container } = show();
    await waitFor(() => expect(asked).toHaveBeenCalledTimes(2));
    await Promise.all(asked.mock.results.map((r) => r.value));
    expect(container.innerHTML).toBe("");
  });

  it("shows nothing when the server cannot be asked", async () => {
    vi.spyOn(api, "isMock", "get").mockReturnValue(false);
    const asked = vi.spyOn(endpoints, "authProviders").mockRejectedValue(new Error("offline"));
    const { container } = show();
    await waitFor(() => expect(asked).toHaveBeenCalledTimes(2));
    await Promise.allSettled(asked.mock.results.map((r) => r.value));
    expect(container.innerHTML).toBe("");
  });
});
