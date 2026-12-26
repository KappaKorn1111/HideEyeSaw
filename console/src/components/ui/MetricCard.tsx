import type { ReactNode } from "react";
import { StatusBadge } from "./StatusBadge";
import type { StatusValue } from "../../status/statusMap";

export interface MetricCardProps {
  readonly label: string;
  readonly value: string;
  readonly status?: StatusValue;
  readonly hint?: ReactNode;
  /** Technical values use monospace. */
  readonly technical?: boolean;
}

export function MetricCard({ label, value, status, hint, technical }: MetricCardProps) {
  return (
    <div className="hes-metric">
      <div className="hes-metric__header">
        <p className="hes-metric__label">{label}</p>
        {status ? <StatusBadge status={status} /> : null}
      </div>
      <p className={technical ? "hes-metric__value hes-mono" : "hes-metric__value"}>
        {value}
      </p>
      {hint ? <div className="hes-metric__hint">{hint}</div> : null}
    </div>
  );
}
