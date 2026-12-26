import type { StatusIcon } from "../../status/statusMap";

interface IconProps {
  readonly name: StatusIcon;
  readonly decorative?: boolean;
  readonly title?: string;
}

/** Inline SVG status icons. Decorative by default; pass title for meaningful icons. */
export function StatusIconGlyph({ name, decorative = true, title }: IconProps) {
  const common = {
    width: 14,
    height: 14,
    viewBox: "0 0 16 16",
    fill: "none",
    stroke: "currentColor",
    strokeWidth: 1.75,
    "aria-hidden": decorative ? true : undefined,
    role: decorative ? undefined : "img",
  } as const;

  const label = title ?? name;

  switch (name) {
    case "check":
      return (
        <svg {...common}>
          {!decorative ? <title>{label}</title> : null}
          <path d="M3 8.5 6.5 12 13 4" />
        </svg>
      );
    case "shield":
      return (
        <svg {...common}>
          {!decorative ? <title>{label}</title> : null}
          <path d="M8 2 13 4v4c0 3.2-2.2 5.4-5 6.5C5.2 13.4 3 11.2 3 8V4l5-2Z" />
        </svg>
      );
    case "info":
      return (
        <svg {...common}>
          {!decorative ? <title>{label}</title> : null}
          <circle cx="8" cy="8" r="6" />
          <path d="M8 7v4M8 5h.01" />
        </svg>
      );
    case "clock":
      return (
        <svg {...common}>
          {!decorative ? <title>{label}</title> : null}
          <circle cx="8" cy="8" r="6" />
          <path d="M8 5v3.5L10.5 10" />
        </svg>
      );
    case "alert":
      return (
        <svg {...common}>
          {!decorative ? <title>{label}</title> : null}
          <path d="M8 2 14 13H2L8 2Z" />
          <path d="M8 6.5v3M8 11.5h.01" />
        </svg>
      );
    case "ban":
      return (
        <svg {...common}>
          {!decorative ? <title>{label}</title> : null}
          <circle cx="8" cy="8" r="6" />
          <path d="M4.5 4.5 11.5 11.5" />
        </svg>
      );
    case "x":
      return (
        <svg {...common}>
          {!decorative ? <title>{label}</title> : null}
          <path d="M4 4 12 12M12 4 4 12" />
        </svg>
      );
    case "offline":
      return (
        <svg {...common}>
          {!decorative ? <title>{label}</title> : null}
          <path d="M2 8c2.5-3 9.5-3 12 0M4.5 10.5c1.5-1.8 5.5-1.8 7 0M8 13h.01" />
          <path d="M3 3 13 13" />
        </svg>
      );
    case "question":
      return (
        <svg {...common}>
          {!decorative ? <title>{label}</title> : null}
          <circle cx="8" cy="8" r="6" />
          <path d="M6.5 6a1.8 1.8 0 0 1 3.2 1c0 1.2-1.5 1.5-1.5 2.5M8 11.5h.01" />
        </svg>
      );
    case "review":
      return (
        <svg {...common}>
          {!decorative ? <title>{label}</title> : null}
          <path d="M3 3h7l3 3v7H3V3Z" />
          <path d="M10 3v3h3M5.5 9h5M5.5 11.5h3.5" />
        </svg>
      );
    default: {
      const _exhaustive: never = name;
      return <span aria-hidden="true">{String(_exhaustive)}</span>;
    }
  }
}

export function NavIcon({
  name,
}: {
  readonly name: "analysis" | "engineering" | "cases" | "evidence" | "lab" | "updates";
}) {
  const common = {
    width: 16,
    height: 16,
    viewBox: "0 0 16 16",
    fill: "none",
    stroke: "currentColor",
    strokeWidth: 1.5,
    "aria-hidden": true as const,
  };

  switch (name) {
    case "analysis":
      return (
        <svg {...common}>
          <path d="M3 12V4M7 12V7M11 12V5M14 12H2" />
        </svg>
      );
    case "engineering":
      return (
        <svg {...common}>
          <circle cx="8" cy="8" r="3" />
          <path d="M8 2v2M8 12v2M2 8h2M12 8h2M3.8 3.8l1.4 1.4M10.8 10.8l1.4 1.4M3.8 12.2l1.4-1.4M10.8 5.2l1.4-1.4" />
        </svg>
      );
    case "cases":
      return (
        <svg {...common}>
          <path d="M3 5h10v8H3V5Z" />
          <path d="M6 5V3.5h4V5" />
        </svg>
      );
    case "evidence":
      return (
        <svg {...common}>
          <path d="M4 2h6l3 3v9H4V2Z" />
          <path d="M10 2v3h3M6 8h4M6 10.5h3" />
        </svg>
      );
    case "lab":
      return (
        <svg {...common}>
          <path d="M6 2h4v5l3 6H3l3-6V2Z" />
          <path d="M5 13h6" />
        </svg>
      );
    case "updates":
      return (
        <svg {...common}>
          <path d="M8 3v7M5.5 7.5 8 10l2.5-2.5" />
          <path d="M3 12h10" />
        </svg>
      );
    default: {
      const _exhaustive: never = name;
      return <span aria-hidden="true">{String(_exhaustive)}</span>;
    }
  }
}
