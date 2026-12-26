import { screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";
import { axe } from "vitest-axe";
import { renderShell } from "../helpers/render";

describe("HideEyeSaw application shell", () => {
  it("renders the branded shell with navigation and main content", () => {
    renderShell("/analysis");
    expect(screen.getAllByText("HideEyeSaw").length).toBeGreaterThan(0);
    expect(screen.getByRole("navigation", { name: "Primary" })).toBeInTheDocument();
    expect(screen.getByRole("main")).toBeInTheDocument();
    expect(
      screen.getByRole("heading", { level: 1, name: "Analysis" }),
    ).toBeInTheDocument();
    expect(
      screen.getByRole("contentinfo", { name: "Console status" }),
    ).toBeInTheDocument();
  });

  it("resolves each primary route and marks the active nav item", async () => {
    const user = userEvent.setup();
    renderShell("/analysis");

    const routes = [
      { path: "Engineering", heading: "Engineering" },
      { path: "Cases", heading: "Cases" },
      { path: "Evidence", heading: "Evidence" },
      { path: "Lab", heading: "Lab" },
      { path: "Updates", heading: "Updates" },
      { path: "Analysis", heading: "Analysis" },
    ] as const;

    for (const route of routes) {
      await user.click(screen.getByRole("link", { name: new RegExp(route.path) }));
      expect(
        screen.getByRole("heading", { level: 1, name: route.heading }),
      ).toBeInTheDocument();
      const active = screen.getByRole("link", { name: new RegExp(route.path) });
      expect(active.className).toContain("hes-nav-item--active");
      expect(within(active).getByText("(current)")).toBeInTheDocument();
      expect(within(active).getByText("Current page")).toBeInTheDocument();
    }
  });

  it("shows a useful not-found state for unknown routes", () => {
    renderShell("/does-not-exist");
    expect(screen.getByRole("heading", { name: "Not found" })).toBeInTheDocument();
    expect(screen.getByRole("link", { name: "Go to Analysis" })).toBeInTheDocument();
  });

  it("has no critical accessibility violations on Analysis", async () => {
    const { container } = renderShell("/analysis");
    const results = await axe(container);
    expect(results.violations).toEqual([]);
  });
});
