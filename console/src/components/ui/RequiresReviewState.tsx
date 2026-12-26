import type { ReactNode } from "react";
import { AlertBanner } from "./AlertBanner";

export interface RequiresReviewStateProps {
  readonly children?: ReactNode;
}

export function RequiresReviewState({ children }: RequiresReviewStateProps) {
  return (
    <div data-state="requires_review">
      <AlertBanner status="requires_review" title="Human review required" live="polite">
        {children ?? (
          <p>
            High-impact actions cannot proceed until an authorized operator reviews and
            confirms. AI cannot self-approve.
          </p>
        )}
      </AlertBanner>
    </div>
  );
}
