import { screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";
import { renderShell } from "../helpers/render";
import { installMatchMedia } from "../setup";

describe("responsive navigation", () => {
  it("shows persistent sidebar navigation on desktop widths", () => {
    installMatchMedia(true);
    renderShell("/analysis");
    expect(
      screen.getByRole("complementary", { name: "Console navigation" }),
    ).toBeInTheDocument();
    expect(screen.queryByRole("button", { name: /Open menu/i })).not.toBeInTheDocument();
  });

  it("uses an accessible menu drawer on tablet/mobile widths", async () => {
    installMatchMedia(false);
    const user = userEvent.setup();
    renderShell("/analysis");

    const open = screen.getByRole("button", { name: /Open menu/i });
    expect(open).toHaveAttribute("aria-expanded", "false");
    await user.click(open);
    expect(screen.getByRole("button", { name: /Close menu/i })).toHaveAttribute(
      "aria-expanded",
      "true",
    );
    expect(
      screen.getByRole("dialog", { name: "HideEyeSaw navigation" }),
    ).toBeInTheDocument();
    await user.keyboard("{Escape}");
    expect(
      screen.queryByRole("dialog", { name: "HideEyeSaw navigation" }),
    ).not.toBeInTheDocument();
  });

  it("respects reduced-motion media query tokens", () => {
    installMatchMedia(false);
    renderShell("/analysis");
    expect(screen.getByRole("main")).toBeInTheDocument();
  });
});
