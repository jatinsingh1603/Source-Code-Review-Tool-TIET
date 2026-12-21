import { describe, expect, it, vi } from "vitest";
import { fireEvent, screen } from "@testing-library/react";
import { SuppressDialog } from "@/pages/FindingsPage";
import { renderPage } from "./support/page";

function day(offset: number): string {
  const d = new Date();
  d.setDate(d.getDate() + offset);
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
}

describe("Accepting a risk until a date", () => {
  it("sends the reason alone when no day is chosen", () => {
    const onSuppress = vi.fn();
    renderPage(<SuppressDialog open onClose={() => {}} onSuppress={onSuppress} />);
    fireEvent.change(screen.getByLabelText("Reason"), { target: { value: "Fixed upstream next release" } });
    fireEvent.click(screen.getByRole("button", { name: "Suppress" }));
    expect(onSuppress).toHaveBeenCalledWith("Fixed upstream next release", undefined);
  });

  it("sends the day the acceptance ends and refuses one that is not in the future", () => {
    const onSuppress = vi.fn();
    renderPage(<SuppressDialog open onClose={() => {}} onSuppress={onSuppress} />);
    fireEvent.change(screen.getByLabelText("Reason"), { target: { value: "Vendor patch due" } });
    const until = screen.getByLabelText(/Accept until/);
    const suppress = screen.getByRole("button", { name: "Suppress" }) as HTMLButtonElement;
    fireEvent.change(until, { target: { value: day(0) } });
    expect(suppress.disabled).toBe(true);
    expect(screen.getByText("Choose a day after today.")).toBeTruthy();
    fireEvent.change(until, { target: { value: day(30) } });
    expect(suppress.disabled).toBe(false);
    fireEvent.click(suppress);
    expect(onSuppress).toHaveBeenCalledWith("Vendor patch due", day(30));
  });
});
