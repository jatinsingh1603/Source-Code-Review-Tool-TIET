import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import type { EvidenceCheck } from "@/api/types";
import { EvidenceNote } from "@/components/EvidenceNote";
import { UndecidedNote } from "@/components/UndecidedNote";

const aside: EvidenceCheck = {
  rationale: "unsupported",
  problem: "sanitiser_off_path",
  dismissal_set_aside: true,
  sanitiser: "shlex.quote",
  sanitiser_location: { path: "app/views.py", start_line: 9 },
};

describe("EvidenceNote", () => {
  it("says that a dismissal was set aside, why, and where the named check is", () => {
    render(<EvidenceNote check={aside} />);
    const note = screen.getByRole("note");
    expect(note.textContent).toContain("Needs review.");
    expect(note.textContent).toContain("not on the way from the untrusted value");
    expect(note.textContent).toContain("shlex.quote app/views.py:9");
  });

  it("names the first step of the function that the model was not shown", () => {
    render(
      <EvidenceNote
        check={{
          rationale: "unsupported",
          problem: "operation_not_shown",
          dismissal_set_aside: true,
          sanitiser: "",
          sanitiser_location: { path: "api/accounts.py", start_line: 42 },
        }}
      />,
    );
    const note = screen.getByRole("note");
    expect(note.textContent).toContain("was not shown every step of the function");
    expect(note.textContent).toContain("did not see: api/accounts.py:42");
  });

  it("marks a confirmation whose reason does not hold without setting anything aside", () => {
    render(<EvidenceNote check={{ rationale: "unsupported", problem: "line_not_shown" }} />);
    expect(screen.getByRole("note").textContent).toMatch(/^Rationale not supported\./);
  });

  it("names what was confirmed and stays silent when nothing could be checked", () => {
    const { container, rerender } = render(
      <EvidenceNote check={{ rationale: "supported", sanitiser: "shlex.quote" }} />,
    );
    expect(container.textContent).toContain("fits this kind of flaw: shlex.quote");
    rerender(<EvidenceNote check={{ rationale: "not_checked" }} />);
    expect(container.textContent).toBe("");
    rerender(<EvidenceNote check={null} />);
    expect(container.textContent).toBe("");
  });

  it("replaces the note that the model could not decide, because it did", () => {
    const { container } = render(
      <UndecidedNote verdict={{ is_vulnerable: null, confidence: "high", reasoning: "", check: aside }} />,
    );
    expect(container.textContent).toBe("");
  });
});
