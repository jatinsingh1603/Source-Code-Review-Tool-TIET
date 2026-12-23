import { describe, expect, it } from "vitest";
import { render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import { ProjectProvider } from "@/app/project-context";
import { SessionProvider } from "@/app/session";
import { ToastProvider } from "@/components/ui";
import IntegrationsPage from "@/pages/IntegrationsPage";

describe("Integrations", () => {
  it("offers no control that does nothing and lists nothing that does not exist", () => {
    const { container } = render(
      <QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
        <MemoryRouter future={{ v7_startTransition: true, v7_relativeSplatPath: true }}>
          <ToastProvider>
            <SessionProvider>
              <ProjectProvider>
                <IntegrationsPage />
              </ProjectProvider>
            </SessionProvider>
          </ToastProvider>
        </MemoryRouter>
      </QueryClientProvider>,
    );
    expect(screen.queryAllByRole("checkbox")).toHaveLength(0);
    // The sync knows no board columns of these names, and the extension has no Privacy Inspect.
    expect(container.textContent).not.toMatch(/not available|Fix now|Kanban|Privacy Inspect/i);
    expect(container.textContent).toContain("Issue sync");
  });
});
