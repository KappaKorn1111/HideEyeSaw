import type { ReactNode } from "react";
import { getStatusDefinition, type StatusValue } from "../../status/statusMap";
import { StatusIconGlyph } from "../icons/StatusIcons";

export interface AlertBannerProps {
  readonly status: StatusValue;
  readonly title: string;
  readonly children: ReactNode;
  readonly action?: ReactNode;
  readonly live?: "polite" | "assertive" | "off";
}

export function AlertBanner({
  status,
  title,
  children,
  action,
  live = "polite",
}: AlertBannerProps) {
  const def = getStatusDefinition(status);
  const liveRegion = live === "off" ? undefined : live;

  return (
    <div
      className={`hes-alert hes-alert--${def.visualToken}`}
      role="status"
      aria-live={liveRegion}
      data-status={def.value}
    >
      <div className="hes-alert__icon" aria-hidden="true">
        <StatusIconGlyph name={def.icon} decorative />
      </div>
      <div className="hes-alert__body">
        <p className="hes-alert__title">
          <span className="hes-alert__status-label">{def.label}:</span> {title}
        </p>
        <div className="hes-alert__content">{children}</div>
        {action ? <div className="hes-alert__action">{action}</div> : null}
      </div>
    </div>
  );
}
