import { useState } from "react";
import { useOutletContext } from "react-router-dom";
import { QuarantinePanel } from "../components/intake/QuarantinePanel";
import { AlertBanner } from "../components/ui/AlertBanner";
import { EmptyState } from "../components/ui/EmptyState";
import { MetricCard } from "../components/ui/MetricCard";
import type { QuarantineView } from "../domain/intake";
import { EMPTY_VAULT_POSTURE } from "../domain/vault";
import { findRouteByPath } from "../navigation/routes";
import { PageFrame } from "./PageFrame";

interface OutletCtx {
  readonly online: boolean;
}

export function EvidencePage() {
  const { online } = useOutletContext<OutletCtx>();
  const route = findRouteByPath("/evidence");
  const vault = EMPTY_VAULT_POSTURE;
  const [quarantine, setQuarantine] = useState<QuarantineView | null>(null);
  const pending = quarantine?.pendingCount;

  return (
    <PageFrame
      title={route?.pageTitle ?? "Evidence"}
      description={route?.description ?? ""}
    >
      <AlertBanner status="informational" title="Sealed evidence is immutable" live="off">
        <p>
          Corrections create a new evidence record with <code>supersedes_id</code>.
          Private forensic identifiers are not placed in URLs. The local HideEyeSaw
          evidence vault requires encryption at rest in production and append-only
          chain-of-custody events. Intake never executes imported content.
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
            label="Vault encryption"
            value={vault.encryptionRequired ? "Required" : "Optional"}
            status={vault.encryptionRequired ? "verified" : "warning"}
          />
          <MetricCard
            label="Local artifacts"
            value={String(vault.artifactCount)}
            status="informational"
          />
          <MetricCard
            label="Quarantine pending"
            value={pending === undefined ? "Not loaded" : String(pending)}
            status={
              pending === undefined
                ? "unknown"
                : pending > 0
                  ? "warning"
                  : "informational"
            }
          />
        </div>
      </section>

      <section className="hes-section" aria-labelledby="vault-posture">
        <h2 id="vault-posture" className="hes-section__title">
          Local evidence vault
        </h2>
        <p>
          Content-addressed storage, SHA-256 integrity, provenance, duplicate
          relationships, and chain-of-custody validation run in the HideEyeSaw vault.
          Incomplete ingests stay outside validated storage until explicit repair.
        </p>
      </section>

      <QuarantinePanel view={quarantine} onLoad={setQuarantine} />

      <section className="hes-section" aria-labelledby="evidence-list">
        <h2 id="evidence-list" className="hes-section__title">
          Evidence records
        </h2>
        <EmptyState
          title="No evidence loaded"
          reason="This session has no evidence records. Empty is not an integrity failure."
          nextAction={
            <p>
              Import authorized artifacts only through HideEyeSaw intake. Evidence is
              never sent to external services by default.
            </p>
          }
        />
      </section>
    </PageFrame>
  );
}
