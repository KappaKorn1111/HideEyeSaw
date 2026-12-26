import type { ReactNode } from "react";
import type { SafeErrorView } from "../../lib/safeError";

export interface ErrorStateProps {
  readonly error: SafeErrorView;
  readonly onRetry?: () => void;
  readonly preserveHint?: ReactNode;
}

/**
 * Safe error state — no secrets or stack traces.
 * Provides retry when safe and a reference ID when available.
 */
export function ErrorState({ error, onRetry, preserveHint }: ErrorStateProps) {
  return (
    <div
      className="hes-state hes-state--error"
      data-state="error"
      role="alert"
      aria-live="assertive"
    >
      <h2 className="hes-state__title">{error.title}</h2>
      <p className="hes-state__body">{error.message}</p>
      {error.referenceId ? (
        <p className="hes-state__meta">
          Reference ID: <code>{error.referenceId}</code>
        </p>
      ) : null}
      {preserveHint ? <div className="hes-state__preserve">{preserveHint}</div> : null}
      {error.retryable && onRetry ? (
        <div className="hes-state__action">
          <button
            type="button"
            className="hes-button hes-button--primary"
            onClick={onRetry}
          >
            Retry
          </button>
        </div>
      ) : null}
    </div>
  );
}
