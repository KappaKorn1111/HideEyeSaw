import { useOutletContext } from "react-router-dom";
import { AlertBanner } from "../components/ui/AlertBanner";
import { EmptyState } from "../components/ui/EmptyState";
import { MetricCard } from "../components/ui/MetricCard";
import { findRouteByPath } from "../navigation/routes";
import { PageFrame } from "./PageFrame";

interface OutletCtx {
  readonly online: boolean;
}

export function EvidencePage() {
  const { online } = useOutletContext<OutletCtx>();
  const route = findRouteByPath("/evidence");

  return (
    <PageFrame
      title={route?.pageTitle ?? "Evidence"}
      description={route?.description ?? ""}
    >
      <AlertBanner status="informational" title="Sealed evidence is immutable" live="off">
        <p>
          Corrections create a new evidence record with <code>supersedes_id</code>.
          Private forensic identifiers are not placed in URLs.
        </p>
      </AlertBanner>

      {!online ? (
        <AlertBanner status="offline" title="Evidence import disabled while offline">
          <p>Previously loaded safe summaries remain visible; imports are blocked.</p>
        </AlertBanner>
      ) : null}

      <section className="hes-section" aria-labelledby="evidence-metrics">
        <h2 id="evidence-metrics" className="hes-section__title">
          Integrity posture
        </h2>
        <div className="hes-metric-grid">
          <MetricCard
            label="Sealing"
            value="Required before citation"
            status="verified"
          />
          <MetricCard
            label="Confidence"
            value="Shown separately from severity"
            status="informational"
          />
          <MetricCard
            label="Inferences"
            value="Always labeled as inferred"
            status="warning"
          />
        </div>
      </section>

      <section className="hes-section" aria-labelledby="evidence-list">
        <h2 id="evidence-list" className="hes-section__title">
          Evidence records
        </h2>
        <EmptyState
          title="No evidence loaded"
          reason="This session has no evidence records. Empty is not an integrity failure."
          nextAction={
            <p>
              Import authorized artifacts only. Evidence is never sent to external
              services by default.
            </p>
          }
        />
      </section>
    </PageFrame>
  );
}
