import { useOutletContext } from "react-router-dom";
import { AlertBanner } from "../components/ui/AlertBanner";
import { EmptyState } from "../components/ui/EmptyState";
import { MetricCard } from "../components/ui/MetricCard";
import { findRouteByPath } from "../navigation/routes";
import { PageFrame } from "./PageFrame";

interface OutletCtx {
  readonly online: boolean;
}

export function LabPage() {
  const { online } = useOutletContext<OutletCtx>();
  const route = findRouteByPath("/lab");

  return (
    <PageFrame title={route?.pageTitle ?? "Lab"} description={route?.description ?? ""}>
      <AlertBanner status="informational" title="Authorized lab use only" live="off">
        <p>
          Virtual-hardware scenarios support defensive validation. The console does not
          execute imported files or enable malware propagation.
        </p>
      </AlertBanner>

      {!online ? (
        <AlertBanner status="offline" title="Remote lab orchestration unavailable">
          <p>Local scenario descriptors may still be reviewed offline.</p>
        </AlertBanner>
      ) : null}

      <section className="hes-section" aria-labelledby="lab-metrics">
        <h2 id="lab-metrics" className="hes-section__title">
          Lab controls
        </h2>
        <div className="hes-metric-grid">
          <MetricCard label="Sandbox isolation" value="Required" status="verified" />
          <MetricCard
            label="File execution"
            value="Disabled in console"
            status="blocked"
          />
          <MetricCard
            label="External telemetry"
            value="None automatic"
            status="healthy"
          />
        </div>
      </section>

      <section className="hes-section" aria-labelledby="lab-scenarios">
        <h2 id="lab-scenarios" className="hes-section__title">
          Virtual scenarios
        </h2>
        <EmptyState
          title="No scenarios loaded in the console"
          reason="Scenario contracts run via virtual-hardware tooling. None are attached to this UI session."
          nextAction={
            <p>
              Use make virtual-test from the repository to exercise deterministic
              scenarios.
            </p>
          }
        />
      </section>
    </PageFrame>
  );
}
