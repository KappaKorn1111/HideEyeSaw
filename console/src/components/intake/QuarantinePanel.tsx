import { useState } from "react";
import type { QuarantineView, RefusedInput } from "../../domain/intake";
import { readIntakeOutput, type BoundaryResult } from "../../lib/apiBoundary";
import type { SafeErrorView } from "../../lib/safeError";
import { AlertBanner } from "../ui/AlertBanner";
import { DataTable, type DataTableColumn } from "../ui/DataTable";
import { EmptyState } from "../ui/EmptyState";
import { ErrorState } from "../ui/ErrorState";
import { MetricCard } from "../ui/MetricCard";
import { Pagination } from "../ui/Pagination";
import { StatusBadge } from "../ui/StatusBadge";

const MAX_FILE_BYTES = 32 * 1024 * 1024;
const PAGE_SIZE = 50;

export interface QuarantinePanelProps {
  readonly view: QuarantineView | null;
  readonly onLoad: (view: QuarantineView | null) => void;
}

function statusText(item: RefusedInput): string {
  switch (item.status) {
    case "pending":
      return "Awaiting review";
    case "accepted_after_review":
      return "Released after review; not evidence until taken in again";
    case "rejected":
      return item.quarantineId === null
        ? "Rejected at intake; no content kept"
        : "Rejected after review; content retained";
  }
}

function notLoaded(message: string): BoundaryResult<QuarantineView> {
  return {
    ok: false,
    error: { title: "Intake output not loaded", message, retryable: false },
  };
}

async function readFile(file: File): Promise<BoundaryResult<QuarantineView>> {
  if (file.size > MAX_FILE_BYTES) {
    return notLoaded("The file is larger than 32 MiB.");
  }
  try {
    return readIntakeOutput(await file.text());
  } catch {
    return notLoaded("The browser could not read the file.");
  }
}

const COLUMNS: readonly DataTableColumn<RefusedInput>[] = [
  { id: "source", header: "Source", cell: (item) => item.source, technical: true },
  { id: "reason", header: "Reason", cell: (item) => item.reason, technical: true },
  {
    id: "limit",
    header: "Triggering limit",
    cell: (item) => item.limit ?? "No limit involved",
    technical: true,
  },
  {
    id: "status",
    header: "Status",
    cell: (item) => (
      <>
        <StatusBadge
          status={item.status === "pending" ? "requires_review" : "informational"}
        />{" "}
        {statusText(item)}
      </>
    ),
  },
];

/**
 * Shows what intake quarantined or rejected and which limit caused it, from intake output
 * the operator selects. The file is read in the browser and sent nowhere.
 */
export function QuarantinePanel({ view, onLoad }: QuarantinePanelProps) {
  const [error, setError] = useState<SafeErrorView | null>(null);
  const [page, setPage] = useState(1);

  async function load(file: File) {
    const outcome = await readFile(file);
    // A failed load clears the previous report, so old counts are never taken for new ones.
    setPage(1);
    setError(outcome.ok ? null : outcome.error);
    onLoad(outcome.ok ? outcome.data : null);
  }

  return (
    <section className="hes-section" aria-labelledby="quarantine-posture">
      <h2 id="quarantine-posture" className="hes-section__title">
        Intake quarantine
      </h2>
      <p>
        Unsupported or suspicious inputs stay in quarantine, separate from trusted
        evidence. Releasing one requires an authorized review through the intake command.
      </p>
      <div className="hes-file-field">
        <label htmlFor="intake-output">Load intake output (JSON)</label>
        <input
          id="intake-output"
          type="file"
          accept=".json,application/json"
          aria-describedby="intake-output-hint"
          onChange={(event) => {
            const file = event.target.files?.[0];
            if (file) {
              void load(file);
            }
          }}
        />
        <p id="intake-output-hint" className="hes-metric__hint">
          Output of <code>list_quarantine</code> or <code>intake_artifact</code>. The file
          stays in this browser.
        </p>
      </div>

      {error ? <ErrorState error={error} /> : null}
      {view ? <LoadedView view={view} page={page} onPage={setPage} /> : null}
      {!view && !error ? (
        <EmptyState
          title="Quarantine status not loaded"
          reason="The console has not read a quarantine report in this session. This does not mean quarantine is empty."
        />
      ) : null}
    </section>
  );
}

function LoadedView({
  view,
  page,
  onPage,
}: {
  readonly view: QuarantineView;
  readonly page: number;
  readonly onPage: (page: number) => void;
}) {
  const pageCount = Math.max(1, Math.ceil(view.refused.length / PAGE_SIZE));
  const start = (page - 1) * PAGE_SIZE;
  const rows = view.refused
    .slice(start, start + PAGE_SIZE)
    .map((item, index) => ({ ...item, key: String(start + index) }));

  return (
    <>
      {view.outcome === "failed" ? (
        <AlertBanner status="failed" title="Intake failed">
          <p>
            HideEyeSaw could not complete this intake, and nothing was accepted. The
            intake result lists the error.
          </p>
        </AlertBanner>
      ) : null}
      <p>
        {view.kind === "quarantine_report"
          ? "Quarantine report from "
          : `Intake ${view.outcome ?? "outcome"} at `}
        <time dateTime={view.recordedAt}>{view.recordedAt}</time>
      </p>
      <div className="hes-metric-grid">
        <MetricCard
          label="Pending review"
          value={String(view.pendingCount)}
          status={view.pendingCount > 0 ? "warning" : "informational"}
        />
        <MetricCard
          label="Accepted after review"
          value={String(view.acceptedAfterReviewCount)}
          status="informational"
        />
        <MetricCard
          label="Rejected"
          value={String(view.rejectedCount)}
          status="informational"
        />
      </div>
      <DataTable
        caption="Quarantined and rejected inputs"
        columns={COLUMNS}
        rows={rows}
        getRowId={(row) => row.key}
        emptyMessage="Nothing was quarantined or rejected."
      />
      {pageCount > 1 ? (
        <Pagination page={page} pageCount={pageCount} onPageChange={onPage} />
      ) : null}
    </>
  );
}
