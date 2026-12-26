import { useMemo } from "react";
import { useOutletContext } from "react-router-dom";
import {
  DEFENSIVE_BOUNDARIES,
  FORTRESS_GATES,
  OPERATING_LOOP,
  buildConsoleSnapshot,
  isHighImpactStage,
  type OperatingLoopState,
} from "../domain";
import { AlertBanner } from "../components/ui/AlertBanner";
import { DataTable, type DataTableColumn } from "../components/ui/DataTable";
import { EmptyState } from "../components/ui/EmptyState";
import { MetricCard } from "../components/ui/MetricCard";
import { StatusBadge } from "../components/ui/StatusBadge";
import { findRouteByPath } from "../navigation/routes";
import { PageFrame } from "./PageFrame";

interface OutletCtx {
  readonly online: boolean;
}

interface DetectionRow {
  readonly id: string;
  readonly title: string;
  readonly severity: string;
  readonly confidence: string;
  readonly provenance: string;
  readonly inferred: boolean;
}

const DETECTION_COLUMNS: DataTableColumn<DetectionRow>[] = [
  {
    id: "title",
    header: "Detection",
    cell: (row) => (
      <>
        {row.title}
        {row.inferred ? (
          <span className="hes-inferred-tag"> Inferred (not confirmed)</span>
        ) : null}
      </>
    ),
  },
  {
    id: "severity",
    header: "Severity",
    cell: (row) => <span>{row.severity}</span>,
  },
  {
    id: "confidence",
    header: "Confidence",
    technical: true,
    cell: (row) => row.confidence,
  },
  {
    id: "status",
    header: "Status",
    cell: () => <StatusBadge status="requires_review" />,
  },
  {
    id: "provenance",
    header: "Provenance",
    technical: true,
    cell: (row) => row.provenance,
  },
];

const INITIAL_LOOP: OperatingLoopState = {
  currentStage: "Review",
  status: "awaiting_approval",
  jobId: "job-demo-001",
};

export function AnalysisPage() {
  const { online } = useOutletContext<OutletCtx>();
  const route = findRouteByPath("/analysis");
  const snapshot = useMemo(() => buildConsoleSnapshot(INITIAL_LOOP), []);
  const detections: DetectionRow[] = [];

  return (
    <PageFrame
      title={route?.pageTitle ?? "Analysis"}
      description={route?.description ?? ""}
    >
      {!online ? (
        <AlertBanner status="offline" title="Remote analysis actions disabled">
          <p>Local review of previously loaded summaries remains available.</p>
        </AlertBanner>
      ) : null}

      <section className="hes-section" aria-labelledby="analysis-metrics">
        <h2 id="analysis-metrics" className="hes-section__title">
          Console snapshot
        </h2>
        <div className="hes-metric-grid">
          <MetricCard label="Product" value={snapshot.productName} status="verified" />
          <MetricCard
            label="Job"
            value={snapshot.loop.jobId}
            technical
            status="requires_review"
            hint="High-impact stages require human approval."
          />
          <MetricCard
            label="Fortress gates"
            value={`${String(snapshot.fortress.enforcedGates)}/${String(snapshot.fortress.totalGates)} enforced`}
            status="healthy"
          />
          <MetricCard
            label="Loop status"
            value={snapshot.loop.status.replaceAll("_", " ")}
            status="pending"
          />
        </div>
      </section>

      <section className="hes-section" aria-labelledby="analysis-loop">
        <h2 id="analysis-loop" className="hes-section__title">
          Operating loop
        </h2>
        <ol className="hes-loop">
          {OPERATING_LOOP.map((stage) => {
            const active = stage === snapshot.loop.currentStage;
            return (
              <li
                key={stage}
                className={[
                  "hes-loop__item",
                  active ? "hes-loop__item--active" : "",
                  isHighImpactStage(stage) ? "hes-loop__item--gated" : "",
                ]
                  .filter(Boolean)
                  .join(" ")}
                aria-current={active ? "step" : undefined}
              >
                <span className="hes-loop__label">{stage}</span>
                {active ? (
                  <StatusBadge status="requires_review" detail="Current stage" />
                ) : null}
                {isHighImpactStage(stage) ? (
                  <span className="hes-loop__gate">Approval gated</span>
                ) : null}
              </li>
            );
          })}
        </ol>
      </section>

      <section className="hes-section" aria-labelledby="analysis-boundaries">
        <h2 id="analysis-boundaries" className="hes-section__title">
          Defensive boundaries
        </h2>
        <ul>
          {DEFENSIVE_BOUNDARIES.map((item) => (
            <li key={item}>{item}</li>
          ))}
        </ul>
      </section>

      <section className="hes-section" aria-labelledby="analysis-fortress">
        <h2 id="analysis-fortress" className="hes-section__title">
          Fortress gate summary
        </h2>
        <p>
          Enforcing {String(snapshot.fortress.enforcedGates)}/
          {String(snapshot.fortress.totalGates)} gates. Failures are release-blocking.
        </p>
        <ul>
          {FORTRESS_GATES.map((gate) => (
            <li key={gate}>{gate}</li>
          ))}
        </ul>
      </section>

      <section className="hes-section" aria-labelledby="analysis-detections">
        <h2 id="analysis-detections" className="hes-section__title">
          Detections
        </h2>
        {detections.length === 0 ? (
          <EmptyState
            title="No detections yet"
            reason="No detection records are loaded in this local session. This is an empty dataset, not a failure."
            nextAction={
              <p>
                Import authorized evidence from the Evidence area when ready. AI
                conclusions are never shown as confirmed facts.
              </p>
            }
          />
        ) : (
          <DataTable
            caption="Detection results"
            columns={DETECTION_COLUMNS}
            rows={detections}
            getRowId={(row) => row.id}
          />
        )}
      </section>
    </PageFrame>
  );
}
