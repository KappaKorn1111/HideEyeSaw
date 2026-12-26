export interface LoadingStateProps {
  readonly label?: string;
  readonly rows?: number;
}

/**
 * Skeleton loading state that preserves layout and announces progress.
 * No endless spinner without context.
 */
export function LoadingState({
  label = "Loading HideEyeSaw data",
  rows = 3,
}: LoadingStateProps) {
  const safeRows = Math.max(1, Math.min(rows, 8));
  return (
    <div
      className="hes-loading"
      role="status"
      aria-live="polite"
      aria-busy="true"
      data-state="loading"
    >
      <p className="hes-loading__label">{label}…</p>
      <div className="hes-loading__skeletons" aria-hidden="true">
        {Array.from({ length: safeRows }, (_, i) => (
          <div key={i} className="hes-skeleton-row" />
        ))}
      </div>
    </div>
  );
}
