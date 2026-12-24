import { describe, expect, it } from "vitest";
import { render, screen } from "@testing-library/react";
import type { LlmVerdict } from "@/api/types";
import { UndecidedNote } from "@/components/UndecidedNote";
import { verdictOf } from "@/lib/domain";

const verdict = (is_vulnerable: boolean | null, confidence = 0.9): LlmVerdict => ({
  is_vulnerable,
  confidence,
  reasoning: "",
});

describe("a model verdict on the finding page", () => {
  it("reads no answer as needs review, never as a false positive", () => {
    expect(verdictOf({ status: "open", llm: verdict(null) })).toEqual({ kind: "rev", conf: null, undecided: true });
    const missing = { ...verdict(null), is_vulnerable: undefined } as unknown as LlmVerdict;
    expect(verdictOf({ status: "open", llm: missing })?.kind).toBe("rev");
    expect(verdictOf({ status: "open", llm: null, verdict: "uncertain" })?.undecided).toBe(true);
  });

  it("keeps the two decided verdicts as they were", () => {
    expect(verdictOf({ status: "open", llm: verdict(true) })).toEqual({ kind: "conf", conf: 0.9 });
    expect(verdictOf({ status: "open", llm: verdict(false) })).toEqual({ kind: "fp", conf: 0.9 });
  });

  it("says what the model still needed to see", () => {
    const needs = [{ kind: "caller", symbol: "load_account", reason: "Who calls it?" }];
    render(<UndecidedNote verdict={{ ...verdict(null), needs }} />);
    expect(screen.getByText("Undecided, needs human review.")).toBeTruthy();
    expect(screen.getByText("load_account")).toBeTruthy();
    expect(screen.getByRole("note").textContent).toContain("the callers of load_account: Who calls it?");
  });

  it("says so when the answers disagreed, instead of blaming the code it saw", () => {
    const consensus = { samples: 2, votes_vulnerable: 1, votes_safe: 1, tie: true };
    render(<UndecidedNote verdict={{ ...verdict(null), consensus }} />);
    expect(screen.getByRole("note").textContent).toContain("answers did not support one verdict");
  });

  it("shows nothing for a verdict that was reached", () => {
    const { container } = render(<UndecidedNote verdict={verdict(false)} />);
    expect(container.innerHTML).toBe("");
  });
});
