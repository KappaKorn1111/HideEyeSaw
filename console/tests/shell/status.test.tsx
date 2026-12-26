import { render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { StatusBadge } from "../../src/components/ui/StatusBadge";
import { AlertBanner } from "../../src/components/ui/AlertBanner";
import { STATUS_VALUES, getStatusDefinition } from "../../src/status/statusMap";

describe("accessible status indicators", () => {
  it("includes text labels for every status value", () => {
    for (const value of STATUS_VALUES) {
      const def = getStatusDefinition(value);
      const { unmount } = render(<StatusBadge status={value} />);
      const badge = screen.getByLabelText(new RegExp(`Status: ${def.label}`));
      expect(badge).toHaveAttribute("data-status", value);
      expect(badge.textContent).toContain(def.label);
      expect(badge.textContent).toContain(def.description);
      unmount();
    }
  });

  it("never communicates status by color alone in alert banners", () => {
    render(
      <AlertBanner status="blocked" title="Action blocked">
        <p>Human approval is required.</p>
      </AlertBanner>,
    );
    expect(screen.getByText(/Blocked:/i)).toBeInTheDocument();
    expect(screen.getByText("Action blocked")).toBeInTheDocument();
    expect(screen.getByRole("status")).toHaveAttribute("data-status", "blocked");
  });

  it("maps cyan/amber/red/neutral visual tokens with labels", () => {
    expect(getStatusDefinition("verified").visualToken).toBe("info");
    expect(getStatusDefinition("verified").label).toBe("Verified");
    expect(getStatusDefinition("requires_review").visualToken).toBe("warning");
    expect(getStatusDefinition("requires_review").label).toBe("Requires review");
    expect(getStatusDefinition("blocked").visualToken).toBe("danger");
    expect(getStatusDefinition("blocked").label).toBe("Blocked");
    expect(getStatusDefinition("unknown").visualToken).toBe("neutral");
    expect(getStatusDefinition("unknown").label).toBe("Unknown");
  });
});
