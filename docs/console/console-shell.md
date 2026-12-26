# HideEyeSaw Console Shell

The operator console is a local-first TypeScript/React application in `console/`.

## Visual direction

- Dark terminal-inspired surfaces
- High-contrast text
- Cyan informational / trusted accent
- Amber warning / attention accent
- Red failure / blocked accent
- Neutral unknown / offline accents
- Monospace for technical identifiers; sans-serif for explanatory copy
- No flashing animations; reduced-motion disables skeleton motion

Design tokens live in `console/src/styles/tokens.css`.

## Layout

| Region | Role |
|---|---|
| Skip link | Keyboard jump to main content |
| Header | HideEyeSaw brand, command search, connectivity status |
| Navigation | Functional areas (not separate products) |
| Main | Page title, breadcrumbs context, page content |
| Status bar | Connectivity, Fortress, sync label |
| Toast | Polite/assertive status announcements |

## Routes

| Path | Area |
|---|---|
| `/analysis` | Detections, scoring, operating loop |
| `/engineering` | Firmware / build gates |
| `/cases` | Investigation cases |
| `/evidence` | Sealed evidence records, vault posture, intake quarantine status |
| `/lab` | Virtual-hardware / lab controls |
| `/updates` | Signed update validation (confirmation required) |

Unknown routes render the shared not-found state.

## Status communication (Fortress)

Every status uses the centralized map in `console/src/status/statusMap.ts`:

- Healthy, Verified, Informational, Pending, Warning, Blocked, Failed, Offline, Unknown, Requires review

Each indicator includes a text label, semantic `data-status`, description for assistive tech, and an optional icon. Color is never the only signal.

## States

Shared components cover Loading, Empty, Error, Offline, Unauthorized, Not found, Success, Partial data, and Requires review. Error views redact secrets and stacks (`console/src/lib/safeError.ts`).

## Data boundary

API payloads are validated with Prompt 03 domain validators (`validateEntityAtBoundary`). Malformed responses become safe error views. Confidence is shown separately from severity; inferred data is labeled as inferred.

## Security

The console does not collect credentials, auto-send evidence externally, execute imports, or expose private keys. High-impact update actions require an explicit confirmation dialog. Offline mode disables remote actions without silently queueing sensitive work. The Evidence page reads intake output that the operator selects, in the browser only, and shows each quarantined or rejected input with its reason and triggering limit. Until a file is loaded it says "Not loaded" rather than showing zeros.
