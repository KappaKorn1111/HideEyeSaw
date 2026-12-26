import { render, type RenderOptions } from "@testing-library/react";
import type { ReactElement, ReactNode } from "react";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { AppShell } from "../../src/components/shell/AppShell";
import {
  AnalysisPage,
  CasesPage,
  EngineeringPage,
  EvidencePage,
  LabPage,
  NotFoundPage,
  UpdatesPage,
} from "../../src/pages";

function ShellRoutes({ children }: { readonly children?: ReactNode }) {
  return (
    <Routes>
      <Route element={<AppShell />}>
        <Route path="/analysis" element={<AnalysisPage />} />
        <Route path="/engineering" element={<EngineeringPage />} />
        <Route path="/cases" element={<CasesPage />} />
        <Route path="/evidence" element={<EvidencePage />} />
        <Route path="/lab" element={<LabPage />} />
        <Route path="/updates" element={<UpdatesPage />} />
        <Route path="*" element={children ?? <NotFoundPage />} />
      </Route>
    </Routes>
  );
}

export function renderWithRouter(
  ui: ReactElement | null,
  options?: {
    readonly route?: string;
    readonly renderOptions?: Omit<RenderOptions, "wrapper">;
  },
) {
  const route = options?.route ?? "/analysis";
  return render(
    <MemoryRouter initialEntries={[route]}>{ui ?? <ShellRoutes />}</MemoryRouter>,
    options?.renderOptions,
  );
}

export function renderShell(route = "/analysis") {
  return render(
    <MemoryRouter initialEntries={[route]}>
      <ShellRoutes />
    </MemoryRouter>,
  );
}
