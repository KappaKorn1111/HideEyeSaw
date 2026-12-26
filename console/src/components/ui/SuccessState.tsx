import type { ReactNode } from "react";
import { AlertBanner } from "./AlertBanner";

export interface SuccessStateProps {
  readonly title: string;
  readonly children?: ReactNode;
}

export function SuccessState({ title, children }: SuccessStateProps) {
  return (
    <div data-state="success">
      <AlertBanner status="verified" title={title} live="polite">
        {children ?? <p>The operation completed successfully.</p>}
      </AlertBanner>
    </div>
  );
}
