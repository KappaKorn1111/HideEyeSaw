import { act, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { renderShell } from "../helpers/render";

describe("offline behavior", () => {
  it("announces offline mode and keeps navigation usable", async () => {
    Object.defineProperty(window.navigator, "onLine", {
      configurable: true,
      get: () => true,
    });
    renderShell("/analysis");

    act(() => {
      Object.defineProperty(window.navigator, "onLine", {
        configurable: true,
        get: () => false,
      });
      window.dispatchEvent(new Event("offline"));
    });

    expect(
      await screen.findByRole("heading", { name: /Console is offline/i }),
    ).toBeInTheDocument();
    expect(screen.getByText(/paused \(offline\)/i)).toBeInTheDocument();
    expect(screen.getByRole("navigation", { name: "Primary" })).toBeInTheDocument();
    expect(screen.getByRole("link", { name: /Cases/ })).toBeInTheDocument();

    Object.defineProperty(window.navigator, "onLine", {
      configurable: true,
      get: () => true,
    });
  });
});
