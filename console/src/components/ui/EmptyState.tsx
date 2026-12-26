import type { ReactNode } from "react";

export interface EmptyStateProps {
  readonly title: string;
  readonly reason: string;
  readonly nextAction?: ReactNode;
}

/** Empty is not failure — explain why and offer a safe next action. */
export function EmptyState({ title, reason, nextAction }: EmptyStateProps) {
  return (
    <div className="hes-state hes-state--empty" data-state="empty" role="status">
      <h2 className="hes-state__title">{title}</h2>
      <p className="hes-state__body">{reason}</p>
      {nextAction ? <div className="hes-state__action">{nextAction}</div> : null}
    </div>
  );
}
