import { StatusBadge } from "../ui/StatusBadge";
import type { StatusValue } from "../../status/statusMap";

export interface StatusBarProps {
  readonly online: boolean;
  readonly fortressStatus: StatusValue;
  readonly syncLabel: string;
}

export function StatusBar({ online, fortressStatus, syncLabel }: StatusBarProps) {
  return (
    <footer className="hes-statusbar" role="contentinfo" aria-label="Console status">
      <div className="hes-statusbar__item">
        <span className="hes-statusbar__label">Connectivity</span>
        <StatusBadge status={online ? "healthy" : "offline"} />
      </div>
      <div className="hes-statusbar__item">
        <span className="hes-statusbar__label">Fortress</span>
        <StatusBadge
          status={fortressStatus}
          detail="Fortress gates remain release-blocking"
        />
      </div>
      <div className="hes-statusbar__item">
        <span className="hes-statusbar__label">Sync</span>
        <span className="hes-mono" aria-live="polite">
          {syncLabel}
        </span>
      </div>
    </footer>
  );
}
