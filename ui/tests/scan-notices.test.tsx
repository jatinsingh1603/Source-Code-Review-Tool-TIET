import { describe, expect, it } from "vitest";
import { render, screen } from "@testing-library/react";
import { ScanNotices } from "@/pages/ScanPage";

describe("Scan notices", () => {
  it("shows each notice the server recorded, and nothing without one", () => {
    const message = "The offline mock provider was used because no provider is configured.";
    const { container, rerender } = render(<ScanNotices notices={[{ code: "provider_fallback_mock", message }]} />);
    expect(screen.getByRole("status").textContent).toBe(message);
    rerender(<ScanNotices />);
    expect(container.textContent).toBe("");
  });
});
