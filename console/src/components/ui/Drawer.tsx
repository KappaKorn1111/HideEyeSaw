import { useEffect, useId, useRef, type ReactNode } from "react";
import { useFocusTrap } from "../../hooks/useFocusTrap";

export interface DrawerProps {
  readonly open: boolean;
  readonly title: string;
  readonly children: ReactNode;
  readonly onClose: () => void;
}

/**
 * Mobile/tablet navigation drawer with focus trap and Escape-to-close.
 * Focus returns to the trigger via useFocusTrap cleanup.
 */
export function Drawer({ open, title, children, onClose }: DrawerProps) {
  const titleId = useId();
  const panelRef = useRef<HTMLDivElement>(null);
  useFocusTrap(panelRef, open);

  useEffect(() => {
    if (!open) {
      return;
    }
    function onKeyDown(event: KeyboardEvent): void {
      if (event.key === "Escape") {
        event.preventDefault();
        onClose();
      }
    }
    document.addEventListener("keydown", onKeyDown);
    return () => {
      document.removeEventListener("keydown", onKeyDown);
    };
  }, [open, onClose]);

  return (
    <div
      className={open ? "hes-drawer-root hes-drawer-root--open" : "hes-drawer-root"}
      aria-hidden={!open}
    >
      <button
        type="button"
        className="hes-drawer__backdrop"
        tabIndex={open ? 0 : -1}
        aria-label="Close navigation menu"
        onClick={onClose}
        hidden={!open}
      />
      <div
        ref={panelRef}
        id="hes-nav-drawer"
        className="hes-drawer"
        role="dialog"
        aria-modal={open ? true : undefined}
        aria-labelledby={titleId}
        hidden={!open}
        tabIndex={-1}
      >
        <header className="hes-drawer__header">
          <h2 id={titleId}>{title}</h2>
          <button
            type="button"
            className="hes-button hes-button--ghost"
            onClick={onClose}
            aria-label="Close navigation menu"
          >
            Close
          </button>
        </header>
        <div className="hes-drawer__body">{children}</div>
      </div>
    </div>
  );
}
