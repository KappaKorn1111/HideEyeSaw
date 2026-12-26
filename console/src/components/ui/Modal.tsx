import { useEffect, useId, useRef, type ReactNode } from "react";
import { useFocusTrap } from "../../hooks/useFocusTrap";

export interface ModalProps {
  readonly open: boolean;
  readonly title: string;
  readonly children: ReactNode;
  readonly onClose: () => void;
  readonly initialFocusRef?: React.RefObject<HTMLElement | null>;
}

export function Modal({ open, title, children, onClose, initialFocusRef }: ModalProps) {
  const titleId = useId();
  const panelRef = useRef<HTMLDivElement>(null);
  useFocusTrap(panelRef, open);

  useEffect(() => {
    if (!open) {
      return;
    }
    const previousOverflow = document.body.style.overflow;
    document.body.style.overflow = "hidden";

    function onKeyDown(event: KeyboardEvent): void {
      if (event.key === "Escape") {
        event.preventDefault();
        onClose();
      }
    }
    document.addEventListener("keydown", onKeyDown);

    const focusTarget = initialFocusRef?.current ?? panelRef.current;
    focusTarget?.focus();

    return () => {
      document.body.style.overflow = previousOverflow;
      document.removeEventListener("keydown", onKeyDown);
    };
  }, [open, onClose, initialFocusRef]);

  if (!open) {
    return null;
  }

  return (
    <div className="hes-overlay" role="presentation">
      <button
        type="button"
        className="hes-overlay__backdrop"
        aria-label="Close dialog"
        onClick={onClose}
      />
      <div
        ref={panelRef}
        className="hes-modal"
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
        tabIndex={-1}
      >
        <header className="hes-modal__header">
          <h2 id={titleId}>{title}</h2>
          <button
            type="button"
            className="hes-button hes-button--ghost"
            onClick={onClose}
            aria-label="Close"
          >
            Close
          </button>
        </header>
        <div className="hes-modal__body">{children}</div>
      </div>
    </div>
  );
}
