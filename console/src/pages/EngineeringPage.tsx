import { useOutletContext } from "react-router-dom";
import { AlertBanner } from "../components/ui/AlertBanner";
import { EmptyState } from "../components/ui/EmptyState";
import { MetricCard } from "../components/ui/MetricCard";
import { StatusBadge } from "../components/ui/StatusBadge";
import { findRouteByPath } from "../navigation/routes";
import { PageFrame } from "./PageFrame";

interface OutletCtx {
  readonly online: boolean;
}

export function EngineeringPage() {
  const { online } = useOutletContext<OutletCtx>();
  const route = findRouteByPath("/engineering");

  return (
    <PageFrame
      title={route?.pageTitle ?? "Engineering"}
      description={route?.description ?? ""}
    >
      {!online ? (
        <AlertBanner status="offline" title="Remote engineering actions disabled">
          <p>Local firmware metadata review remains available when previously loaded.</p>
        </AlertBanner>
      ) : null}

      <section className="hes-section" aria-labelledby="eng-metrics">
        <h2 id="eng-metrics" className="hes-section__title">
          Build readiness
        </h2>
        <div className="hes-metric-grid">
          <MetricCard label="Signature gate" value="Required" status="verified" />
          <MetricCard label="Hash gate" value="Required" status="verified" />
          <MetricCard label="Rollback gate" value="Required" status="verified" />
          <MetricCard
            label="Hardware compatibility"
            value="Required"
            status="informational"
          />
        </div>
      </section>

      <section className="hes-section" aria-labelledby="eng-builds">
        <h2 id="eng-builds" className="hes-section__title">
          Firmware builds
        </h2>
        <p>
          Status legend uses text labels — for example <StatusBadge status="pending" />{" "}
          and <StatusBadge status="failed" /> — never color alone.
        </p>
        <EmptyState
          title="No firmware builds loaded"
          reason="This local session has no firmware build records. Empty means no records, not a build failure."
          nextAction={
            <p>
              Load signed build metadata through authorized local tooling when available.
            </p>
          }
        />
      </section>
    </PageFrame>
  );
}
