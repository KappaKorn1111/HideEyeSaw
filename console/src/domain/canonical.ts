/** Canonical JSON serialization and SHA-256 helpers for HideEyeSaw. */

function sortValue(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map(sortValue);
  }
  if (value !== null && typeof value === "object") {
    const entries = Object.entries(value as Record<string, unknown>).sort(([a], [b]) =>
      a < b ? -1 : a > b ? 1 : 0,
    );
    const out: Record<string, unknown> = {};
    for (const [key, nested] of entries) {
      out[key] = sortValue(nested);
    }
    return out;
  }
  return value;
}

/** Deterministic UTF-8 JSON with recursively sorted object keys. */
export function canonicalize(value: unknown): string {
  return JSON.stringify(sortValue(value));
}

function bytesToHex(bytes: ArrayBuffer): string {
  return [...new Uint8Array(bytes)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

/** SHA-256 hex digest of canonical JSON (Web Crypto). */
export async function sha256Canonical(value: unknown): Promise<string> {
  const encoded = new TextEncoder().encode(canonicalize(value));
  const digest = await crypto.subtle.digest("SHA-256", encoded);
  return bytesToHex(digest);
}

/** Stable ordering for timeline events with identical timestamps. */
export function compareTimelineOrder(
  a: { observed_at: string; id: string },
  b: { observed_at: string; id: string },
): number {
  if (a.observed_at < b.observed_at) return -1;
  if (a.observed_at > b.observed_at) return 1;
  if (a.id < b.id) return -1;
  if (a.id > b.id) return 1;
  return 0;
}
