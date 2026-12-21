import { describe, expect, it, vi } from "vitest";
import { fireEvent, screen } from "@testing-library/react";
import { SuppressDialog, daysLeft } from "@/pages/FindingsPage";
import { renderPage } from "./support/page";

function day(offset: number): string {
  const d = new Date();
  d.setDate(d.getDate() + offset);
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
}

describe("Accepting a risk until a date", () => {
  it("needs a day as well as a reason", () => {
    const onSuppress = vi.fn();
    renderPage(<SuppressDialog open onClose={() => {}} onSuppress={onSuppress} />);
    fireEvent.change(screen.getByLabelText("Reason"), { target: { value: "Fixed upstream next release" } });
    const suppress = screen.getByRole("button", { name: "Suppress" }) as HTMLButtonElement;
    expect(suppress.disabled).toBe(true);
    fireEvent.click(suppress);
    expect(onSuppress).not.toHaveBeenCalled();
  });

  it("counts the days left on an accepted risk", () => {
    const now = new Date(2026, 11, 21);
    expect(daysLeft({ status: "accepted_risk", risk_expires_on: "2026-12-21" }, now)).toBe(0);
    expect(daysLeft({ status: "accepted_risk", risk_expires_on: "2027-01-20" }, now)).toBe(30);
    expect(daysLeft({ status: "open", risk_expires_on: "2027-01-20" }, now)).toBeNull();
    expect(daysLeft({ status: "accepted_risk", risk_expires_on: null }, now)).toBeNull();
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
