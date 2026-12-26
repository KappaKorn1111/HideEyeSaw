import type { ReactNode } from "react";
import { AlertBanner } from "./AlertBanner";

export interface PartialDataStateProps {
  readonly children: ReactNode;
  readonly missingLabel: string;
}

export function PartialDataState({ children, missingLabel }: PartialDataStateProps) {
  return (
    <div className="hes-partial" data-state="partial">
      <AlertBanner status="warning" title="Partial data available" live="polite">
        <p>
          Some fields are unavailable or stale: {missingLabel}. Shown values may be
          incomplete. Inferred data is labeled as inferred.
        </p>
      </AlertBanner>
      {children}
    </div>
  );
}
