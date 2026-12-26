import { Navigate, Route, Routes } from "react-router-dom";
import { AppShell } from "./components/shell/AppShell";
import {
  AnalysisPage,
  CasesPage,
  EngineeringPage,
  EvidencePage,
  LabPage,
  NotFoundPage,
  UpdatesPage,
} from "./pages";
import { DEFAULT_ROUTE_PATH } from "./navigation/routes";

export function App() {
  return (
    <Routes>
      <Route element={<AppShell />}>
        <Route index element={<Navigate to={DEFAULT_ROUTE_PATH} replace />} />
        <Route path="analysis" element={<AnalysisPage />} />
        <Route path="engineering" element={<EngineeringPage />} />
        <Route path="cases" element={<CasesPage />} />
        <Route path="evidence" element={<EvidencePage />} />
        <Route path="lab" element={<LabPage />} />
        <Route path="updates" element={<UpdatesPage />} />
        <Route path="*" element={<NotFoundPage />} />
      </Route>
    </Routes>
  );
}
