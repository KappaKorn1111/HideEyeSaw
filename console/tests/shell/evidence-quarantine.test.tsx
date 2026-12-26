import { render, screen, within } from "@testing-library/react";
import { MemoryRouter, Outlet, Route, Routes } from "react-router-dom";
import { describe, expect, it } from "vitest";
import {
  quarantineSummaryFromCounts,
  type QuarantineSummary,
} from "../../src/domain/intake";
import { EvidencePage } from "../../src/pages";

function quarantinePanel(quarantine?: QuarantineSummary) {
  render(
    <MemoryRouter initialEntries={["/evidence"]}>
      <Routes>
        <Route element={<Outlet context={{ online: true }} />}>
          <Route
            path="/evidence"
            element={<EvidencePage {...(quarantine ? { quarantine } : {})} />}
          />
        </Route>
      </Routes>
    </MemoryRouter>,
  );
  return within(screen.getByRole("region", { name: "Intake quarantine" }));
}

function metric(panel: ReturnType<typeof within>, label: string) {
  return panel.getByText(label).closest(".hes-metric");
}

describe("evidence quarantine panel", () => {
  it("labels the default posture as local and empty", () => {
    const panel = quarantinePanel();
    expect(panel.getByText(/no live quarantine feed bound/)).toBeInTheDocument();
    expect(metric(panel, "Pending review")).toHaveTextContent("0");
    expect(metric(panel, "Last triggered limit")).toHaveTextContent("None recorded");
  });

  it("shows injected counts, reason, and the limit that triggered", () => {
    const panel = quarantinePanel(
      quarantineSummaryFromCounts({
        pendingCount: 3,
        acceptedAfterReviewCount: 2,
        rejectedCount: 5,
        lastReason: "compression_bomb",
        lastTriggeredLimit: "max_zip_compression_ratio",
      }),
    );
    expect(panel.getByText(/Injected quarantine posture/)).toBeInTheDocument();
    expect(metric(panel, "Pending review")).toHaveTextContent("3");
    expect(metric(panel, "Accepted after review")).toHaveTextContent("2");
    expect(metric(panel, "Rejected")).toHaveTextContent("5");
    expect(metric(panel, "Last reason")).toHaveTextContent("compression_bomb");
    expect(metric(panel, "Last triggered limit")).toHaveTextContent(
      "max_zip_compression_ratio",
    );
  });
});
