import type { ReactNode } from "react";

export interface PageTitleProps {
  readonly title: string;
  readonly description?: string;
  readonly actions?: ReactNode;
}

export function PageTitle({ title, description, actions }: PageTitleProps) {
  return (
    <div className="hes-page-title">
      <div className="hes-page-title__text">
        <h1 id="hes-page-heading">{title}</h1>
        {description ? (
          <p className="hes-page-title__description">{description}</p>
        ) : null}
      </div>
      {actions ? <div className="hes-page-title__actions">{actions}</div> : null}
    </div>
  );
}
