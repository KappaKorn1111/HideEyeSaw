export interface OfflineStateProps {
  readonly onRetry?: () => void;
  readonly localAvailable?: readonly string[];
}

export function OfflineState({
  onRetry,
  localAvailable = [
    "Navigation between console areas",
    "Review of previously loaded safe summaries",
    "Local documentation and status explanations",
  ],
}: OfflineStateProps) {
  return (
    <div
      className="hes-state hes-state--offline"
      data-state="offline"
      role="status"
      aria-live="polite"
    >
      <h2 className="hes-state__title">Console is offline</h2>
      <p className="hes-state__body">
        HideEyeSaw cannot reach remote services. Remote actions that change evidence,
        cases, devices, or updates are disabled. Synchronization will not queue sensitive
        actions silently.
      </p>
      <p className="hes-state__meta">
        Sync status: <strong>paused</strong> (offline)
      </p>
      <h3 className="hes-state__subtitle">Still available locally</h3>
      <ul>
        {localAvailable.map((item) => (
          <li key={item}>{item}</li>
        ))}
      </ul>
      {onRetry ? (
        <div className="hes-state__action">
          <button
            type="button"
            className="hes-button hes-button--primary"
            onClick={onRetry}
          >
            Check connection again
          </button>
        </div>
      ) : null}
    </div>
  );
}
