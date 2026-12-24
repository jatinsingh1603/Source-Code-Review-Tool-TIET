import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import { api } from "@/api/client";
import { SessionProvider } from "@/app/session";
import { MockBar } from "@/components/layout/MockBar";
import { ToastProvider } from "@/components/ui";
import { installMockBackend } from "@/mock/backend";
import LoginPage from "@/pages/LoginPage";

function walk(dir: string): string[] {
  return readdirSync(dir).flatMap((f) => {
    const p = join(dir, f);
    return statSync(p).isDirectory() ? walk(p) : [p];
  });
}

const SRC = join(__dirname, "..", "src");

/** Every sentence of the catalogue and every literal text of a page. */
const COPY = [join(SRC, "i18n", "en-GB.json"), ...walk(SRC).filter((f) => f.endsWith(".tsx"))];

describe("what a client can use", () => {
  it.each([/not in this build/i, /not available (on this server )?yet/i, /\bcoming (soon|later|in)\b/i, /not implemented/i, /under construction/i])(
    "no text says %s",
    (word) => expect(COPY.filter((f) => word.test(readFileSync(f, "utf8"))).map((f) => f.slice(SRC.length + 1))).toEqual([]),
  );

  // A control that is always disabled is a promise the product does not keep. An input may be: the
  // scan page shows what a scan was started with, and the settings page who you are.
  it("no page has a button or a switch that can never be used", () => {
    const dead = walk(join(SRC, "pages")).concat(walk(join(SRC, "components"))).flatMap((f) => {
      const code = readFileSync(f, "utf8");
      const tags = code.match(/<(button|Button|Toggle|input type="checkbox")\b(?:[^<>]|=>)*>/g) ?? [];
      return tags.filter((tag) => /\s(disabled|readOnly)(\s|>|\/)/.test(tag)).map((tag) => `${f.slice(SRC.length + 1)}: ${tag}`);
    });
    expect(dead).toEqual([]);
  });
});

describe("product wording", () => {
  // The dashboard is delivered as a product: nothing in it addresses a presenter or calls
  // itself a demonstration. The hosted build is a "Hosted preview".
  it.each([/demo/i, /presenter/i, /\bon stage\b/i])("no source file says %s", (word) => {
    const offenders = walk(SRC).filter((f) => /\.(ts|tsx|css)$/.test(f) && word.test(readFileSync(f, "utf8")));
    expect(offenders.map((f) => f.slice(SRC.length + 1))).toEqual([]);
  });
});

function login() {
  return render(
    <QueryClientProvider client={new QueryClient()}>
      <MemoryRouter initialEntries={["/login"]} future={{ v7_startTransition: true, v7_relativeSplatPath: true }}>
        <ToastProvider>
          <SessionProvider>
            <LoginPage />
          </SessionProvider>
        </ToastProvider>
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

describe("Login", () => {
  it("offers only what the server has: a local account", () => {
    api.setMockHandler(null);
    api.setToken(null);
    login();
    expect(screen.getByRole("button", { name: "Sign in" })).toBeTruthy();
    // One organisation and local accounts: no tenant choice, no single sign-on, no preview entry.
    expect(screen.queryByLabelText("Organisation")).toBeNull();
    expect(screen.queryByRole("button", { name: /SSO/ })).toBeNull();
    expect(screen.queryByRole("button", { name: "Explore the preview" })).toBeNull();
    expect(document.querySelectorAll("button:disabled")).toHaveLength(0);
  });

  it("opens the hosted preview from its own button and labels the sample data", () => {
    installMockBackend(api);
    api.setToken(null);
    login();
    expect(screen.getByRole("button", { name: "Explore the preview" })).toBeTruthy();
    expect(screen.getByRole("note").textContent).toMatch(/sample data/i);
    api.setMockHandler(null);
  });

  it("shows no sample-data strip against a real server", () => {
    api.setMockHandler(null);
    const { container } = render(<MockBar />);
    expect(container.textContent).toBe("");
  });
});
