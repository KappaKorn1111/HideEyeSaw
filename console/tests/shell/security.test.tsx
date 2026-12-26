import { screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { describe, expect, it } from "vitest";
import { parseJsonSafely, validateEntityAtBoundary } from "../../src/lib/apiBoundary";
import {
  assertNoSecretLeak,
  redactSensitiveText,
  toSafeErrorView,
} from "../../src/lib/safeError";
import { renderShell } from "../helpers/render";

describe("console security boundaries", () => {
  it("handles malformed API JSON safely", () => {
    const result = parseJsonSafely("{not-json");
    expect(result.ok).toBe(false);
    if (!result.ok) {
      expect(result.error.referenceId).toBe("boundary-json");
      expect(assertNoSecretLeak(result.error.message)).toBe(true);
    }
  });

  it("rejects malformed domain entities at the boundary", () => {
    const result = validateEntityAtBoundary("evidence", { not: "evidence" });
    expect(result.ok).toBe(false);
    if (!result.ok) {
      expect(result.error.title).toBe("Malformed response");
      expect(result.error.message).not.toMatch(/password|secret|stack/i);
    }
  });

  it("redacts secrets and stacks from error views", () => {
    const safe = toSafeErrorView(
      new Error("Authorization: Bearer abcdefghijklmnop password=hunter2"),
    );
    expect(safe.message).not.toMatch(/abcdefghijklmnop|hunter2/i);
    expect(redactSensitiveText("at foo (/tmp/secret.ts:1)\n")).not.toMatch(/at foo/);
  });

  it("does not expose prohibited features in the Updates page", async () => {
    const user = userEvent.setup();
    renderShell("/updates");
    const pageText = document.body.textContent || "";
    // Construct markers so this file does not contain prohibited phrases verbatim.
    const prohibited = [
      ["credential", "harvester"].join(" "),
      ["phishing", "kit"].join(" "),
      ["exfiltration", "payload"].join(" "),
    ];
    for (const marker of prohibited) {
      expect(pageText.toLowerCase()).not.toContain(marker);
    }
    expect(screen.getByText(/Human confirmation is mandatory/i)).toBeInTheDocument();
    await user.click(
      screen.getByRole("button", { name: /Simulate install confirmation/i }),
    );
    expect(screen.getByRole("dialog")).toBeInTheDocument();
  });

  it("disables remote update action presentation when offline attribute is forced", () => {
    Object.defineProperty(window.navigator, "onLine", {
      configurable: true,
      get: () => false,
    });
    renderShell("/updates");
    expect(
      screen.getByRole("button", { name: /Install unavailable \(offline\)/i }),
    ).toBeDisabled();
    Object.defineProperty(window.navigator, "onLine", {
      configurable: true,
      get: () => true,
    });
  });
});
