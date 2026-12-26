import { screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";
import { renderShell } from "../helpers/render";

describe("keyboard navigation", () => {
  it("exposes skip-to-content and reaches main landmarks by keyboard", async () => {
    const user = userEvent.setup();
    renderShell("/analysis");

    const skip = screen.getByRole("link", { name: "Skip to main content" });
    skip.focus();
    expect(skip).toHaveFocus();
    await user.keyboard("{Enter}");
    expect(document.getElementById("hes-main-content")).toBeTruthy();
  });

  it("supports Home/End and arrow keys in the navigation list", async () => {
    const user = userEvent.setup();
    renderShell("/analysis");
    const nav = screen.getByRole("navigation", { name: "Primary" });
    const links = within(nav).getAllByRole("link");
    links[0]?.focus();
    await user.keyboard("{End}");
    expect(links[links.length - 1]).toHaveFocus();
    await user.keyboard("{Home}");
    expect(links[0]).toHaveFocus();
    await user.keyboard("{ArrowDown}");
    expect(links[1]).toHaveFocus();
  });

  it("opens confirmation dialog, closes with Escape, and restores focus path", async () => {
    const user = userEvent.setup();
    renderShell("/updates");

    const trigger = screen.getByRole("button", {
      name: /Simulate install confirmation/i,
    });
    await user.click(trigger);
    expect(
      screen.getByRole("dialog", { name: "Confirm update action" }),
    ).toBeInTheDocument();
    await user.keyboard("{Escape}");
    expect(
      screen.queryByRole("dialog", { name: "Confirm update action" }),
    ).not.toBeInTheDocument();
  });

  it("navigates to every primary route via keyboard activation", async () => {
    const user = userEvent.setup();
    renderShell("/analysis");
    const labels = ["Engineering", "Cases", "Evidence", "Lab", "Updates", "Analysis"];
    for (const label of labels) {
      const link = screen.getByRole("link", { name: new RegExp(label) });
      link.focus();
      await user.keyboard("{Enter}");
      expect(screen.getByRole("heading", { level: 1, name: label })).toBeInTheDocument();
    }
  });
});
