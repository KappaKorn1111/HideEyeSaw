import { CommandSearch } from "../ui/CommandSearch";
import { StatusBadge } from "../ui/StatusBadge";
import type { StatusValue } from "../../status/statusMap";

export interface HeaderProps {
  readonly online: boolean;
  readonly consoleStatus: StatusValue;
  readonly menuOpen: boolean;
  readonly showMenuButton: boolean;
  readonly onMenuToggle: () => void;
  readonly menuButtonRef: React.RefObject<HTMLButtonElement | null>;
}

export function Header({
  online,
  consoleStatus,
  menuOpen,
  showMenuButton,
  onMenuToggle,
  menuButtonRef,
}: HeaderProps) {
  return (
    <header className="hes-header">
      <div className="hes-header__brand">
        {showMenuButton ? (
          <button
            ref={menuButtonRef}
            type="button"
            className="hes-button hes-button--ghost hes-header__menu"
            aria-expanded={menuOpen}
            aria-controls="hes-nav-drawer"
            onClick={onMenuToggle}
          >
            {menuOpen ? "Close menu" : "Open menu"}
          </button>
        ) : null}
        <div className="hes-header__title-block">
          <p className="hes-header__product">HideEyeSaw</p>
          <p className="hes-header__subtitle">Operator console</p>
        </div>
      </div>
      <div className="hes-header__search">
        <CommandSearch />
      </div>
      <div className="hes-header__status" aria-label="Console connectivity status">
        <StatusBadge
          status={online ? consoleStatus : "offline"}
          detail={
            online
              ? "Network connectivity available"
              : "Offline — remote actions disabled"
          }
        />
      </div>
    </header>
  );
}
