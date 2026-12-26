import type { ReactNode } from "react";
import { PageTitle } from "../components/ui/PageTitle";

export interface PageFrameProps {
  readonly title: string;
  readonly description: string;
  readonly actions?: ReactNode;
  readonly children: ReactNode;
}

export function PageFrame({ title, description, actions, children }: PageFrameProps) {
  return (
    <div className="hes-page">
      <PageTitle title={title} description={description} actions={actions} />
      {children}
    </div>
  );
}
