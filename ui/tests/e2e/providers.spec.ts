import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { expect, test } from "@playwright/test";

const VERDICT = {
  exploitable: "no",
  confidence: 0.6,
  reasoning: "The value is escaped before it is returned.",
  impact: "",
  cited_lines: [1],
  remediation: "",
};

let model: Server;
let sent: string[] = [];

test.beforeAll(async () => {
  model = createServer((request, response) => {
    let body = "";
    request.on("data", (part: Buffer) => (body += part.toString()));
    request.on("end", () => {
      sent.push(body);
      response.setHeader("Content-Type", "application/json");
      response.end(
        JSON.stringify({
          choices: [{ message: { role: "assistant", content: JSON.stringify(VERDICT) } }],
          usage: { prompt_tokens: 100, completion_tokens: 20 },
        }),
      );
    });
  });
  await new Promise<void>((done) => model.listen(0, "127.0.0.1", done));
});

test.afterAll(async () => {
  await new Promise((done) => model.close(done));
});

test("an operator adds a model server, checks it and deletes it", async ({ page }) => {
  sent = [];
  const id = `house_${Date.now()}`;
  const { port } = model.address() as AddressInfo;
  await page.goto("/login");
  await page.getByLabel(/email or user ?name/i).fill("admin");
  await page.getByLabel(/^password$/i).fill("seeded-admin-password");
  await page.getByRole("button", { name: "Sign in" }).click();
  await expect(page).not.toHaveURL(/\/login/);
  await page.goto("/providers");

  await page.getByRole("button", { name: "+ Add provider" }).click();
  const form = page.getByRole("dialog");
  await form.getByLabel(/^Id/).fill(id);
  await form.getByLabel(/^Model/).fill("house-1");
  await form.getByLabel("API key").selectOption({ label: "No key" });
  await form.getByLabel(/^Trust tier/).selectOption("local");
  // An address that the server's configuration does not allow is refused, with what to change.
  await form.getByLabel(/^Endpoint/).fill("https://llm.example.org/v1");
  await form.getByRole("button", { name: "Add provider" }).click();
  await expect(form.getByText(/To allow it, .*provider_host_allowlist/)).toBeVisible();
  await form.getByLabel(/^Endpoint/).fill(`http://127.0.0.1:${port}/v1`);
  await form.getByRole("button", { name: "Add provider" }).click();
  await expect(form).toBeHidden();
  expect(sent).toHaveLength(0);

  const run = page.getByRole("button", { name: `Run the conformance checks of ${id}` });
  const row = page.getByRole("row").filter({ has: run });
  await expect(row.getByText("Never")).toBeVisible();
  await run.click();
  await expect(row.getByRole("button", { name: "Ledger entries" })).toBeVisible({ timeout: 30_000 });
  await expect(row.getByText(/runs here, so no consent is asked/)).toBeVisible();
  expect(sent).toHaveLength(2);
  await row.getByRole("button", { name: "Ledger entries" }).click();
  const ledger = page.getByRole("dialog");
  await expect(ledger.getByText("fn_2", { exact: false }).first()).toBeVisible();
  await ledger.getByRole("button", { name: "Close" }).last().click();

  await page.getByRole("button", { name: `Edit ${id}` }).click();
  await page.getByRole("button", { name: "Delete", exact: true }).click();
  const confirm = page.getByRole("button", { name: "Delete for every organisation" });
  await expect(async () => {
    if (await confirm.isVisible()) await confirm.click();
    await expect(page.getByRole("dialog")).toBeHidden({ timeout: 1000 });
  }).toPass();
  await expect(page.getByRole("button", { name: `Edit ${id}` })).toHaveCount(0);
});
