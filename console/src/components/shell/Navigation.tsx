import { useRef, type KeyboardEvent } from "react";
import { CONSOLE_ROUTES } from "../../navigation/routes";
import { NavItem } from "./NavItem";

export interface NavigationProps {
  readonly onNavigate?: () => void;
  readonly id?: string;
}

export function Navigation({ onNavigate, id = "hes-primary-nav" }: NavigationProps) {
  const listRef = useRef<HTMLUListElement>(null);

  function onKeyDown(event: KeyboardEvent<HTMLUListElement>): void {
    const items = Array.from(
      listRef.current?.querySelectorAll<HTMLAnchorElement>("a.hes-nav-item") ?? [],
    );
    if (items.length === 0) {
      return;
    }
    const currentIndex = items.findIndex((el) => el === document.activeElement);
    if (event.key === "Home") {
      event.preventDefault();
      items[0]?.focus();
      return;
    }
    if (event.key === "End") {
      event.preventDefault();
      items[items.length - 1]?.focus();
      return;
    }
    if (event.key === "ArrowDown" || event.key === "ArrowRight") {
      event.preventDefault();
      const next = currentIndex < 0 ? 0 : (currentIndex + 1) % items.length;
      items[next]?.focus();
      return;
    }
    if (event.key === "ArrowUp" || event.key === "ArrowLeft") {
      event.preventDefault();
      const prev =
        currentIndex < 0
          ? items.length - 1
          : (currentIndex - 1 + items.length) % items.length;
      items[prev]?.focus();
    }
  }

  return (
    <nav className="hes-nav" aria-label="Primary" id={id}>
      <ul ref={listRef} className="hes-nav__list" onKeyDown={onKeyDown}>
        {CONSOLE_ROUTES.map((route) => (
          <li key={route.id}>
            {onNavigate ? (
              <NavItem route={route} onNavigate={onNavigate} />
            ) : (
              <NavItem route={route} />
            )}
          </li>
        ))}
      </ul>
    </nav>
  );
}
