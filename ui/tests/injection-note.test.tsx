import { render, screen } from "@testing-library/react";
import { expect, test } from "vitest";
import type { LlmVerdict } from "@/api/types";
import { InjectionNote } from "@/components/InjectionNote";

const verdict = (fields: Partial<LlmVerdict>) =>
  ({ is_vulnerable: null, confidence: "high", reasoning: "", ...fields }) as LlmVerdict;

test("says that the code addressed the model and that its dismissal was set aside", () => {
  render(<InjectionNote verdict={verdict({ injection_suspected: true, steered_dismissal: true })} />);
  const note = screen.getByRole("note");
  expect(note).toHaveTextContent("Possible prompt injection.");
  expect(note).toHaveTextContent("called this finding not vulnerable");
});

test("keeps to the warning when the model did not dismiss the finding", () => {
  render(<InjectionNote verdict={verdict({ injection_suspected: true, is_vulnerable: true })} />);
  expect(screen.getByRole("note")).not.toHaveTextContent("not vulnerable");
});

test("is not there for ordinary code", () => {
  const { container } = render(<InjectionNote verdict={verdict({ injection_suspected: false })} />);
  expect(container).toBeEmptyDOMElement();
});
