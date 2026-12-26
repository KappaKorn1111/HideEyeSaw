import { useState } from "react";
import { useOutletContext } from "react-router-dom";
import { AlertBanner } from "../components/ui/AlertBanner";
import { ConfirmationDialog } from "../components/ui/ConfirmationDialog";
import { EmptyState } from "../components/ui/EmptyState";
import { MetricCard } from "../components/ui/MetricCard";
import { RequiresReviewState } from "../components/ui/RequiresReviewState";
import { SuccessState } from "../components/ui/SuccessState";
import { findRouteByPath } from "../navigation/routes";
import { PageFrame } from "./PageFrame";

interface OutletCtx {
  readonly online: boolean;
}

export function UpdatesPage() {
  const { online } = useOutletContext<OutletCtx>();
  const route = findRouteByPath("/updates");
  const [confirmOpen, setConfirmOpen] = useState(false);
  const [confirmed, setConfirmed] = useState(false);

  const remoteDisabled = !online;

  return (
    <PageFrame
      title={route?.pageTitle ?? "Updates"}
      description={route?.description ?? ""}
    >
      <RequiresReviewState>
        <p>
          Installing updates is a high-impact action. Human confirmation is mandatory. AI
          cannot self-approve.
        </p>
      </RequiresReviewState>

      {!online ? (
        <AlertBanner status="offline" title="Update install disabled while offline">
          <p>Signed package review may continue locally; install is blocked.</p>
        </AlertBanner>
      ) : null}

      {confirmed ? (
        <SuccessState title="Confirmation recorded">
          <p>
            Operator confirmation was recorded for demonstration. No update package was
            installed by the console shell.
          </p>
        </SuccessState>
      ) : null}

      <section className="hes-section" aria-labelledby="updates-metrics">
        <h2 id="updates-metrics" className="hes-section__title">
          Update gates
        </h2>
        <div className="hes-metric-grid">
          <MetricCard label="Signature" value="Must verify" status="verified" />
          <MetricCard label="Hash" value="Must match" status="verified" />
          <MetricCard label="Rollback" value="Must be ready" status="warning" />
          <MetricCard label="Approval" value="Human required" status="requires_review" />
        </div>
      </section>

      <section className="hes-section" aria-labelledby="updates-list">
        <h2 id="updates-list" className="hes-section__title">
          Update packages
        </h2>
        <EmptyState
          title="No update packages loaded"
          reason="No update entities are present in this session."
          nextAction={
            <div className="hes-state__action">
              <button
                type="button"
                className="hes-button hes-button--primary"
                disabled={remoteDisabled}
                aria-disabled={remoteDisabled}
                title={
                  remoteDisabled
                    ? "Unavailable while offline"
                    : "Requires explicit confirmation"
                }
                onClick={() => {
                  setConfirmOpen(true);
                }}
              >
                {remoteDisabled
                  ? "Install unavailable (offline)"
                  : "Simulate install confirmation"}
              </button>
              {remoteDisabled ? (
                <span className="hes-disabled-reason">
                  Disabled: offline — reconnect to enable remote update actions.
                </span>
              ) : null}
            </div>
          }
        />
      </section>

      <ConfirmationDialog
        open={confirmOpen}
        title="Confirm update action"
        description="This action would alter device update state. Confirm only for authorized defensive updates. The console will not install unsigned packages."
        confirmLabel="Confirm update action"
        destructive
        onCancel={() => {
          setConfirmOpen(false);
        }}
        onConfirm={() => {
          setConfirmOpen(false);
          setConfirmed(true);
        }}
      />
    </PageFrame>
  );
}
