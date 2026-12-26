# HideEyeSaw Console Accessibility

## Requirements met

- Semantic HTML landmarks: banner/header, navigation, main, contentinfo
- Visible `:focus-visible` rings on all interactive controls
- Skip-to-content link
- Correct heading hierarchy per page (`h1` page title, `h2` sections)
- Meaningful link and button names (including active route “(current)” text)
- Form labels for command search
- Status badges and alerts include text labels + descriptions (no color-only status)
- `aria-live` used sparingly for offline/error/toast updates
- Reduced-motion disables non-essential animation
- Touch targets ≥ 44px for primary controls
- Focus trap in modal and navigation drawer; Escape closes overlays; focus returns to trigger

## Keyboard behavior

| Key | Behavior |
|---|---|
| Tab / Shift+Tab | Logical focus order |
| Enter | Activate links and buttons |
| Space | Activate buttons |
| Escape | Close drawer, dialog, menu overlays |
| Arrow keys | Move within primary navigation list and command results |
| Home / End | Jump to first/last nav item or command result |

Positive `tabindex` values are not used except `tabIndex={-1}` for programmatic focus containers.

## Manual keyboard test checklist

1. Tab from skip link through header, navigation, main actions, and status bar.
2. Open and close the mobile navigation drawer with the menu button and Escape.
3. Confirm focus returns to the menu button after drawer close.
4. Navigate every primary route with Enter on nav links.
5. Open the Updates confirmation dialog; cancel with Escape; confirm focus is not lost.
6. Trigger offline (DevTools → Network offline) and confirm the offline panel is announced and remote actions show an explicit disabled reason.
7. Verify status badges remain understandable in grayscale / forced-colors.
8. Confirm no keyboard trap exists outside intentional modal/drawer traps.

## Automated tests

- `console/tests/shell/app-shell.test.tsx` — shell, routes, axe
- `console/tests/shell/keyboard.test.tsx` — keyboard flows
- `console/tests/shell/responsive.test.tsx` — drawer vs sidebar
- `console/tests/shell/status.test.tsx` — status label semantics
- `console/tests/shell/states.test.tsx` — shared states
- `console/tests/shell/offline.test.tsx` — offline announcement
- `console/tests/shell/security.test.tsx` — redaction / boundary

Run: `pnpm test` from the repository root.
