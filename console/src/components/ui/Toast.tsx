import { useEffect } from "react";
import { getStatusDefinition, type StatusValue } from "../../status/statusMap";
import { StatusIconGlyph } from "../icons/StatusIcons";

export interface ToastMessage {
  readonly id: string;
  readonly status: StatusValue;
  readonly title: string;
  readonly body?: string;
}

export interface ToastProps {
  readonly message: ToastMessage | null;
  readonly onDismiss: () => void;
  readonly ttlMs?: number;
}

export function Toast({ message, onDismiss, ttlMs = 5000 }: ToastProps) {
  useEffect(() => {
    if (!message) {
      return;
    }
    const def = getStatusDefinition(message.status);
    const timer = window.setTimeout(
      () => {
        onDismiss();
      },
      def.announceChanges ? Math.max(ttlMs, 6000) : ttlMs,
    );
    return () => {
      window.clearTimeout(timer);
    };
  }, [message, onDismiss, ttlMs]);

  if (!message) {
    return null;
  }

  const def = getStatusDefinition(message.status);

  return (
    <div
      className={`hes-toast hes-toast--${def.visualToken}`}
      role="status"
      aria-live={def.announceChanges ? "assertive" : "polite"}
      data-status={def.value}
    >
      <StatusIconGlyph name={def.icon} decorative />
      <div className="hes-toast__body">
        <p className="hes-toast__title">
          <span className="hes-toast__status">{def.label}:</span> {message.title}
        </p>
        {message.body ? <p className="hes-toast__text">{message.body}</p> : null}
      </div>
      <button
        type="button"
        className="hes-button hes-button--ghost"
        onClick={onDismiss}
        aria-label="Dismiss notification"
      >
        Dismiss
      </button>
    </div>
  );
}
