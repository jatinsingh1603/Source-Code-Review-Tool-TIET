import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import type { Judge, ProviderInfo } from "@/api/types";
import { ModelOpinions } from "@/components/ModelOpinions";
import { UndecidedNote } from "@/components/UndecidedNote";
import { egressSummary } from "@/lib/egress";

const house = { id: "house", name: "House model", local: true, kind: "ollama" } as ProviderInfo;
const vendor = { id: "vendor", name: "Vendor", local: false, kind: "anthropic" } as ProviderInfo;
const judge = (provider: string, name: string, local: boolean): Judge => ({ provider, name, local });

describe("several models that judge a finding", () => {
  it("are all named before code is sent, and a remote one is never called local", () => {
    const said = egressSummary("L3", house, true, null, [judge("vendor", "Vendor", false)]);
    expect(said.title).toBe("Sanitised payloads are sent to Vendor");
    expect(said.body).toContain("judged by 2 models: House model and Vendor");
    expect(said.remains).toBeTruthy();
    const both = egressSummary("L3", vendor, true, null, [judge("other", "Other", false), judge("vendor", "Vendor", false)]);
    expect(both.title).toBe("Sanitised payloads are sent to Vendor and Other");
    expect(both.body).toContain("judged by 2 models");
  });

  it("change nothing in the text when there is only one", () => {
    expect(egressSummary("L3", vendor, true, null, [])).toEqual(egressSummary("L3", vendor, true));
    expect(egressSummary("L3", house, true).title).toBe("Sent only to a local model (House model)");
  });

  it("are shown side by side, with why one gave no answer", () => {
    render(
      <ModelOpinions
        opinions={[
          { provider: "vendor", model: "m-1", is_vulnerable: true, confidence: "high", reasoning: "It reaches the query." },
          { provider: "house", model: "m-2", is_vulnerable: false, confidence: "low", reasoning: "The driver binds it." },
          { provider: "lab", model: "m-3", is_vulnerable: null, failure: "blocked" },
        ]}
      />,
    );
    const rows = screen.getAllByRole("listitem").map((row) => row.textContent);
    expect(rows).toEqual([
      "vendor / m-1: Vulnerable, high confidenceIt reaches the query.",
      "house / m-2: Not vulnerable, low confidenceThe driver binds it.",
      "lab / m-3: Not answered: the egress guard refused the request",
    ]);
  });

  it("are called contradicting when they contradict each other", () => {
    const consensus = { samples: 2, votes_vulnerable: 1, votes_safe: 1, disagreement: true };
    render(<UndecidedNote verdict={{ is_vulnerable: null, confidence: "low", reasoning: "", consensus }} />);
    expect(screen.getByRole("note").textContent).toContain("contradict each other");
  });
});
