/**
 * HideEyeSaw functional navigation routes.
 * Labels are functional areas only — not separate product names (D-002).
 */

export interface ConsoleRoute {
  readonly id: string;
  readonly path: string;
  readonly label: string;
  readonly accessibleName: string;
  readonly pageTitle: string;
  readonly description: string;
  readonly icon: "analysis" | "engineering" | "cases" | "evidence" | "lab" | "updates";
}

export const CONSOLE_ROUTES: readonly ConsoleRoute[] = [
  {
    id: "analysis",
    path: "/analysis",
    label: "Analysis",
    accessibleName: "Analysis — detections, scoring, and review",
    pageTitle: "Analysis",
    description:
      "Review detections, confidence, and severity with provenance-linked observations.",
    icon: "analysis",
  },
  {
    id: "engineering",
    path: "/engineering",
    label: "Engineering",
    accessibleName: "Engineering — firmware and build validation",
    pageTitle: "Engineering",
    description:
      "Inspect firmware build metadata, signatures, and Fortress update gates.",
    icon: "engineering",
  },
  {
    id: "cases",
    path: "/cases",
    label: "Cases",
    accessibleName: "Cases — investigation case management",
    pageTitle: "Cases",
    description: "Track authorized investigations and case lifecycle status.",
    icon: "cases",
  },
  {
    id: "evidence",
    path: "/evidence",
    label: "Evidence",
    accessibleName: "Evidence — sealed forensic records",
    pageTitle: "Evidence",
    description: "Browse sealed evidence records. Sealed evidence is immutable.",
    icon: "evidence",
  },
  {
    id: "lab",
    path: "/lab",
    label: "Lab",
    accessibleName: "Lab — virtual hardware and local tools",
    pageTitle: "Lab",
    description: "Operate virtual-hardware scenarios and local defensive lab tools.",
    icon: "lab",
  },
  {
    id: "updates",
    path: "/updates",
    label: "Updates",
    accessibleName: "Updates — signed package validation",
    pageTitle: "Updates",
    description:
      "Validate signed updates. High-impact install actions require confirmation.",
    icon: "updates",
  },
] as const;

export const DEFAULT_ROUTE_PATH = "/analysis";

export function findRouteByPath(pathname: string): ConsoleRoute | undefined {
  const normalized =
    pathname.length > 1 && pathname.endsWith("/") ? pathname.slice(0, -1) : pathname;
  return CONSOLE_ROUTES.find((route) => route.path === normalized);
}

export function breadcrumbForPath(
  pathname: string,
): readonly { label: string; path?: string }[] {
  const route = findRouteByPath(pathname);
  if (!route) {
    return [{ label: "HideEyeSaw", path: DEFAULT_ROUTE_PATH }, { label: "Not found" }];
  }
  return [{ label: "HideEyeSaw", path: DEFAULT_ROUTE_PATH }, { label: route.pageTitle }];
}
