import { describe, expect, it } from "vitest";
import { screen } from "@testing-library/react";
import EvaluationPage from "@/pages/EvaluationPage";
import PrivacyPage from "@/pages/PrivacyPage";
import { renderPage, serveApi } from "./support/page";

const NONE = { available: false, sample: false, benchmarks: [], leakage: null, job: null };

describe("a server without an evaluation run", () => {
  it("shows no figures on the Evaluation page and says how to get them", async () => {
    await serveApi({ "GET /evaluation": NONE });
    renderPage(<EvaluationPage />, "/evaluation");
    expect(await screen.findByText("No evaluation has run on this server yet")).toBeTruthy();
    expect(screen.getByRole("button", { name: "Run benchmark" })).toBeTruthy();
    expect(screen.queryByText(/Sample results/)).toBeNull();
    expect(screen.queryByRole("table")).toBeNull();
  });

  it("shows no figures in the Privacy Centre", async () => {
    await serveApi({ "GET /evaluation": NONE });
    renderPage(<PrivacyPage />, "/privacy");
    expect(await screen.findByText("No leakage evaluation yet")).toBeTruthy();
    expect(screen.getByText("No frontier yet")).toBeTruthy();
    expect(screen.queryByText(/Sample results/)).toBeNull();
  });

  it("says so when the results cannot be loaded, instead of showing others", async () => {
    await serveApi({
      "GET /evaluation": () => {
        throw new Error("boom");
      },
    });
    renderPage(<EvaluationPage />, "/evaluation");
    expect(await screen.findByText(/could not be loaded/)).toBeTruthy();
  });

  it("keeps the label on the hosted preview's sample results", async () => {
    await serveApi();
    renderPage(<EvaluationPage />, "/evaluation");
    expect(await screen.findByText(/Sample results/)).toBeTruthy();
  });
});
