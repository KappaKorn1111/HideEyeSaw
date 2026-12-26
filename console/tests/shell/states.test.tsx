import { render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { MemoryRouter } from "react-router-dom";
import { describe, expect, it, vi } from "vitest";
import { EmptyState } from "../../src/components/ui/EmptyState";
import { ErrorState } from "../../src/components/ui/ErrorState";
import { LoadingState } from "../../src/components/ui/LoadingState";
import { NotFoundState } from "../../src/components/ui/NotFoundState";
import { OfflineState } from "../../src/components/ui/OfflineState";
import { UnauthorizedState } from "../../src/components/ui/UnauthorizedState";
import { PartialDataState } from "../../src/components/ui/PartialDataState";
import { RequiresReviewState } from "../../src/components/ui/RequiresReviewState";
import { SuccessState } from "../../src/components/ui/SuccessState";
import { assertNoSecretLeak, toSafeErrorView } from "../../src/lib/safeError";

describe("shared application states", () => {
  it("renders loading state with accessible announcement", () => {
    render(<LoadingState label="Loading detections" rows={2} />);
    const status = screen.getByRole("status");
    expect(status).toHaveAttribute("aria-busy", "true");
    expect(status).toHaveAttribute("data-state", "loading");
    expect(screen.getByText(/Loading detections/)).toBeInTheDocument();
  });

  it("renders empty state with reason and next action", () => {
    render(
      <EmptyState
        title="No cases"
        reason="No records in this session."
        nextAction={<button type="button">Create case</button>}
      />,
    );
    expect(screen.getByRole("status")).toHaveAttribute("data-state", "empty");
    expect(screen.getByText("No cases")).toBeInTheDocument();
    expect(screen.getByText(/No records/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Create case" })).toBeInTheDocument();
  });

  it("renders safe error state with retry and no secret leakage", async () => {
    const user = userEvent.setup();
    const onRetry = vi.fn();
    const error = toSafeErrorView(
      new Error(
        "failed token=supersecretvalue123 stack\n    at Object.run (/home/ubuntu/app.ts:1)",
      ),
      { referenceId: "ref-1" },
    );
    expect(assertNoSecretLeak(error.message)).toBe(true);

    render(<ErrorState error={error} onRetry={onRetry} />);
    expect(screen.getByRole("alert")).toHaveAttribute("data-state", "error");
    expect(screen.getByText(/Reference ID/)).toBeInTheDocument();
    expect(screen.queryByText(/supersecretvalue123/)).not.toBeInTheDocument();
    expect(screen.queryByText(/at Object\.run/)).not.toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Retry" }));
    expect(onRetry).toHaveBeenCalledOnce();
  });

  it("renders offline, unauthorized, and not-found states", () => {
    const { rerender } = render(<OfflineState />);
    expect(screen.getByRole("status")).toHaveAttribute("data-state", "offline");
    expect(screen.getByText(/Console is offline/i)).toBeInTheDocument();
    expect(screen.getByText(/Sync status/i)).toBeInTheDocument();

    rerender(
      <MemoryRouter>
        <UnauthorizedState />
      </MemoryRouter>,
    );
    expect(screen.getByRole("status")).toHaveAttribute("data-state", "unauthorized");
    expect(screen.getByText(/Permission required/i)).toBeInTheDocument();

    rerender(
      <MemoryRouter>
        <NotFoundState />
      </MemoryRouter>,
    );
    expect(screen.getByRole("status")).toHaveAttribute("data-state", "not-found");
  });

  it("renders success, partial, and requires-review states", () => {
    const { rerender } = render(<SuccessState title="Saved" />);
    expect(screen.getByText(/Verified:/i)).toBeInTheDocument();

    rerender(
      <PartialDataState missingLabel="confidence score">
        <p>Partial body</p>
      </PartialDataState>,
    );
    expect(screen.getByText(/Partial data available/i)).toBeInTheDocument();
    expect(screen.getByText("Partial body")).toBeInTheDocument();

    rerender(<RequiresReviewState />);
    expect(screen.getByText(/Requires review:/i)).toBeInTheDocument();
  });
});
