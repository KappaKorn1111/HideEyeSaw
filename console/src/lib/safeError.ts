/**
 * Safe error presentation for HideEyeSaw console.
 * Never expose secrets, stack traces, or sensitive internal data to operators.
 */

const SECRET_ASSIGNMENT =
  /\b(?:password|passwd|secret|api[_-]?key|token|private[_-]?key|access[_-]?key)\b\s*[:=]\s*['"]?[^\s'"]+/i;

const BEARER_OR_AUTH = /\b(?:authorization\s*:\s*)?(?:bearer\s+)[a-z0-9._\-+=/]+/i;

const STACK_HINT = /^\s*at\s+\S+/m;

export interface SafeErrorView {
  readonly title: string;
  readonly message: string;
  readonly referenceId?: string;
  readonly retryable: boolean;
}

export function redactSensitiveText(raw: string): string {
  let text = raw.replace(STACK_HINT, "[redacted stack]");
  text = text.replace(new RegExp(SECRET_ASSIGNMENT.source, "gi"), "[redacted]");
  text = text.replace(new RegExp(BEARER_OR_AUTH.source, "gi"), "[redacted]");
  // Strip absolute filesystem paths that may leak environment layout.
  text = text.replace(
    /(?:\/(?:Users|home|var|tmp|opt|root)\/[^\s"']+)/g,
    "[redacted path]",
  );
  return text;
}

export function toSafeErrorView(
  error: unknown,
  options?: { readonly referenceId?: string; readonly fallbackMessage?: string },
): SafeErrorView {
  const fallback =
    options?.fallbackMessage ??
    "The console could not complete this request. No sensitive details are shown.";

  if (error instanceof Error) {
    const redacted = redactSensitiveText(error.message || fallback);
    const hasStack = typeof error.stack === "string" && STACK_HINT.test(error.stack);
    return {
      title: "Request failed",
      message: hasStack ? redactSensitiveText(redacted) : redacted || fallback,
      ...(options?.referenceId !== undefined ? { referenceId: options.referenceId } : {}),
      retryable: true,
    };
  }

  if (typeof error === "string") {
    return {
      title: "Request failed",
      message: redactSensitiveText(error) || fallback,
      ...(options?.referenceId !== undefined ? { referenceId: options.referenceId } : {}),
      retryable: true,
    };
  }

  return {
    title: "Request failed",
    message: fallback,
    ...(options?.referenceId !== undefined ? { referenceId: options.referenceId } : {}),
    retryable: true,
  };
}

export function assertNoSecretLeak(text: string): boolean {
  return (
    !SECRET_ASSIGNMENT.test(text) && !BEARER_OR_AUTH.test(text) && !STACK_HINT.test(text)
  );
}
