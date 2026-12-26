import { Component, type ReactNode } from "react";
import { toSafeErrorView } from "../../lib/safeError";

interface Props {
  readonly children: ReactNode;
}

interface State {
  readonly hasError: boolean;
  readonly message: string;
  readonly referenceId: string;
}

export class ErrorBoundary extends Component<Props, State> {
  public override state: State = {
    hasError: false,
    message: "",
    referenceId: "",
  };

  public static getDerivedStateFromError(error: unknown): State {
    const safe = toSafeErrorView(error, {
      referenceId: `ui-${Date.now().toString(36)}`,
      fallbackMessage: "An unexpected console error occurred. Details are redacted.",
    });
    return {
      hasError: true,
      message: safe.message,
      referenceId: safe.referenceId ?? "ui-unknown",
    };
  }

  public override componentDidCatch(): void {
    // Intentionally do not log secrets or full stacks to the UI.
  }

  public override render(): ReactNode {
    if (this.state.hasError) {
      return (
        <div className="hes-state hes-state--error" role="alert" data-state="error">
          <h1 className="hes-state__title">Console error</h1>
          <p className="hes-state__body">{this.state.message}</p>
          <p className="hes-state__meta">
            Reference ID: <code>{this.state.referenceId}</code>
          </p>
          <div className="hes-state__action">
            <button
              type="button"
              className="hes-button hes-button--primary"
              onClick={() => {
                this.setState({ hasError: false, message: "", referenceId: "" });
              }}
            >
              Try again
            </button>
          </div>
        </div>
      );
    }
    return this.props.children;
  }
}
