import type { ReactNode } from "react";

export interface DataTableColumn<T> {
  readonly id: string;
  readonly header: string;
  readonly cell: (row: T) => ReactNode;
  /** When true, cell content is treated as technical (monospace). */
  readonly technical?: boolean;
}

export interface DataTableProps<T> {
  readonly caption: string;
  readonly columns: readonly DataTableColumn<T>[];
  readonly rows: readonly T[];
  readonly getRowId: (row: T) => string;
  readonly emptyMessage?: string;
}

/**
 * Accessible data table. Status columns must include text labels, not color alone.
 */
export function DataTable<T>({
  caption,
  columns,
  rows,
  getRowId,
  emptyMessage = "No rows to display.",
}: DataTableProps<T>) {
  if (rows.length === 0) {
    return (
      <div className="hes-table-empty" role="status">
        {emptyMessage}
      </div>
    );
  }

  return (
    <div className="hes-table-wrap">
      <table className="hes-table">
        <caption className="hes-visually-hidden">{caption}</caption>
        <thead>
          <tr>
            {columns.map((col) => (
              <th key={col.id} scope="col">
                {col.header}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {rows.map((row) => (
            <tr key={getRowId(row)}>
              {columns.map((col) => (
                <td key={col.id} className={col.technical ? "hes-mono" : undefined}>
                  {col.cell(row)}
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
