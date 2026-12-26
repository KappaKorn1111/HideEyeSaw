export interface PaginationProps {
  readonly page: number;
  readonly pageCount: number;
  readonly onPageChange: (page: number) => void;
  readonly label?: string;
}

export function Pagination({
  page,
  pageCount,
  onPageChange,
  label = "Pagination",
}: PaginationProps) {
  const safeCount = Math.max(1, pageCount);
  const safePage = Math.min(Math.max(1, page), safeCount);

  return (
    <nav className="hes-pagination" aria-label={label}>
      <button
        type="button"
        className="hes-button hes-button--ghost"
        disabled={safePage <= 1}
        aria-disabled={safePage <= 1}
        onClick={() => {
          onPageChange(safePage - 1);
        }}
      >
        Previous
      </button>
      <span className="hes-pagination__status" aria-live="polite">
        Page {safePage} of {safeCount}
      </span>
      <button
        type="button"
        className="hes-button hes-button--ghost"
        disabled={safePage >= safeCount}
        aria-disabled={safePage >= safeCount}
        onClick={() => {
          onPageChange(safePage + 1);
        }}
      >
        Next
      </button>
    </nav>
  );
}
