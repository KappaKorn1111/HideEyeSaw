import { getStatusDefinition, type StatusValue } from "../../status/statusMap";
import { StatusIconGlyph } from "../icons/StatusIcons";

export interface StatusBadgeProps {
  readonly status: StatusValue;
  readonly className?: string;
  /** Extra context announced to assistive tech. */
  readonly detail?: string;
}

/**
 * Accessible status badge — always includes text label + semantic value.
 * Color is never the only signal (Fortress).
 */
export function StatusBadge({ status, className, detail }: StatusBadgeProps) {
  const def = getStatusDefinition(status);
  const accessibleName = detail
    ? `Status: ${def.label}. ${detail}`
    : `Status: ${def.label}. ${def.description}`;

  return (
    <span
      className={["hes-status-badge", `hes-status-badge--${def.visualToken}`, className]
        .filter(Boolean)
        .join(" ")}
      data-status={def.value}
      data-severity={def.severity}
      title={def.description}
      aria-label={accessibleName}
    >
      <StatusIconGlyph name={def.icon} decorative />
      <span className="hes-status-badge__label">{def.label}</span>
      <span className="hes-visually-hidden">{def.description}</span>
    </span>
  );
}
