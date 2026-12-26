/**
 * API response boundary for HideEyeSaw console.
 * Validates payloads with domain validators; malformed data never crashes the UI.
 */

import { DomainValidationError, validateEntity } from "../domain/validate";
import type { DomainEntity, EntityTypeName } from "../domain/types";
import { parseIntakeOutput, type QuarantineView } from "../domain/intake";
import { toSafeErrorView, type SafeErrorView } from "./safeError";

export type BoundaryResult<T> =
  | { readonly ok: true; readonly data: T }
  | { readonly ok: false; readonly error: SafeErrorView };

export function parseJsonSafely(raw: string): BoundaryResult<unknown> {
  try {
    return { ok: true, data: JSON.parse(raw) as unknown };
  } catch (error) {
    return {
      ok: false,
      error: toSafeErrorView(error, {
        fallbackMessage: "Response was not valid JSON.",
        referenceId: "boundary-json",
      }),
    };
  }
}

export function validateEntityAtBoundary(
  entityType: EntityTypeName,
  payload: unknown,
): BoundaryResult<DomainEntity> {
  try {
    const data = validateEntity(entityType, payload);
    return { ok: true, data };
  } catch (error) {
    if (error instanceof DomainValidationError) {
      return {
        ok: false,
        error: {
          title: "Malformed response",
          message:
            "The response did not match the HideEyeSaw domain schema. Details are withheld from the UI log.",
          referenceId: "boundary-schema",
          retryable: false,
        },
      };
    }
    return {
      ok: false,
      error: toSafeErrorView(error, {
        fallbackMessage: "Entity validation failed at the console boundary.",
        referenceId: "boundary-exception",
      }),
    };
  }
}

/**
 * Read intake output an operator selected. Messages name the field at fault and never quote
 * the file, which can hold evidence text.
 */
export function readIntakeOutput(raw: string): BoundaryResult<QuarantineView> {
  let message = "The file is not valid JSON.";
  try {
    const parsed: unknown = JSON.parse(raw);
    message = "The file is not HideEyeSaw intake output.";
    return { ok: true, data: parseIntakeOutput(parsed) };
  } catch (error) {
    if (error instanceof DomainValidationError) {
      message = `${message} ${error.message}.`;
    }
    return {
      ok: false,
      error: {
        title: "Intake output not loaded",
        message,
        referenceId: "boundary-intake",
        retryable: false,
      },
    };
  }
}
