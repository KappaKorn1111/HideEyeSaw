import { useOutletContext } from "react-router-dom";
import { AlertBanner } from "../components/ui/AlertBanner";
import { EmptyState } from "../components/ui/EmptyState";
import { findRouteByPath } from "../navigation/routes";
import { PageFrame } from "./PageFrame";

interface OutletCtx {
  readonly online: boolean;
}

export function CasesPage() {
  const { online } = useOutletContext<OutletCtx>();
  const route = findRouteByPath("/cases");

  return (
    <PageFrame title={route?.pageTitle ?? "Cases"} description={route?.description ?? ""}>
      {!online ? (
        <AlertBanner status="offline" title="Case mutations disabled while offline">
          <p>Creating or closing cases requires connectivity and confirmation.</p>
        </AlertBanner>
      ) : null}

      <section className="hes-section" aria-labelledby="cases-list">
        <h2 id="cases-list" className="hes-section__title">
          Investigation cases
        </h2>
        <EmptyState
          title="No cases in this session"
          reason="No case records are present. This empty state does not imply an authorization failure."
          nextAction={
            online ? (
              <p>
                Open a case only for authorized defensive investigations. Destructive case
                changes require confirmation.
              </p>
            ) : (
              <p>Reconnect before creating or modifying cases.</p>
            )
          }
        />
      </section>
    </PageFrame>
  );
}
