import { useId, useRef } from "react";
import { Modal } from "./Modal";

export interface ConfirmationDialogProps {
  readonly open: boolean;
  readonly title: string;
  readonly description: string;
  readonly confirmLabel?: string;
  readonly cancelLabel?: string;
  readonly destructive?: boolean;
  readonly onConfirm: () => void;
  readonly onCancel: () => void;
}

/**
 * Explicit confirmation for actions that alter evidence, cases, devices, or updates.
 */
export function ConfirmationDialog({
  open,
  title,
  description,
  confirmLabel = "Confirm",
  cancelLabel = "Cancel",
  destructive = false,
  onConfirm,
  onCancel,
}: ConfirmationDialogProps) {
  const descId = useId();
  const cancelRef = useRef<HTMLButtonElement>(null);

  return (
    <Modal open={open} title={title} onClose={onCancel} initialFocusRef={cancelRef}>
      <p id={descId}>{description}</p>
      <div className="hes-dialog-actions" role="group" aria-describedby={descId}>
        <button
          ref={cancelRef}
          type="button"
          className="hes-button hes-button--secondary"
          onClick={onCancel}
        >
          {cancelLabel}
        </button>
        <button
          type="button"
          className={
            destructive
              ? "hes-button hes-button--danger"
              : "hes-button hes-button--primary"
          }
          onClick={onConfirm}
        >
          {confirmLabel}
        </button>
      </div>
    </Modal>
  );
}
