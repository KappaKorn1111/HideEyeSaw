import { NavLink } from "react-router-dom";
import type { ConsoleRoute } from "../../navigation/routes";
import { NavIcon } from "../icons/StatusIcons";

export interface NavItemProps {
  readonly route: ConsoleRoute;
  readonly onNavigate?: () => void;
}

export function NavItem({ route, onNavigate }: NavItemProps) {
  return (
    <NavLink
      to={route.path}
      className={({ isActive }) =>
        isActive ? "hes-nav-item hes-nav-item--active" : "hes-nav-item"
      }
      aria-label={route.accessibleName}
      onClick={() => {
        onNavigate?.();
      }}
    >
      {({ isActive }) => (
        <>
          <NavIcon name={route.icon} />
          <span className="hes-nav-item__label">{route.label}</span>
          {isActive ? (
            <span className="hes-nav-item__current" aria-hidden="true">
              (current)
            </span>
          ) : null}
          {isActive ? <span className="hes-visually-hidden">Current page</span> : null}
        </>
      )}
    </NavLink>
  );
}
