import { useCallback, useEffect, useRef, useState } from "react";
import { Outlet, useLocation } from "react-router-dom";
import { useIsDesktopNav } from "../../hooks/useMediaQuery";
import { useOnlineStatus } from "../../hooks/useOnlineStatus";
import { breadcrumbForPath } from "../../navigation/routes";
import { Breadcrumb } from "../ui/Breadcrumb";
import { Drawer } from "../ui/Drawer";
import { OfflineState } from "../ui/OfflineState";
import { Toast, type ToastMessage } from "../ui/Toast";
import { ErrorBoundary } from "./ErrorBoundary";
import { Header } from "./Header";
import { Navigation } from "./Navigation";
import { SkipLink } from "./SkipLink";
import { StatusBar } from "./StatusBar";

export function AppShell() {
  const online = useOnlineStatus();
  const isDesktop = useIsDesktopNav();
  const location = useLocation();
  const [menuOpen, setMenuOpen] = useState(false);
  const [toast, setToast] = useState<ToastMessage | null>(null);
  const [showOfflinePanel, setShowOfflinePanel] = useState(false);
  const wasOnline = useRef(online);
  const menuButtonRef = useRef<HTMLButtonElement>(null);
  const mainRef = useRef<HTMLElement>(null);

  const closeMenu = useCallback(() => {
    setMenuOpen(false);
  }, []);

  useEffect(() => {
    if (isDesktop) {
      setMenuOpen(false);
    }
  }, [isDesktop]);

  useEffect(() => {
    // Preserve focus in main content after route changes without auto-focusing randomly.
    if (mainRef.current && document.activeElement?.closest(".hes-nav-item")) {
      mainRef.current.focus();
    }
  }, [location.pathname]);

  useEffect(() => {
    if (wasOnline.current && !online) {
      setShowOfflinePanel(true);
      setToast({
        id: `offline-${String(Date.now())}`,
        status: "offline",
        title: "Console went offline",
        body: "Remote actions are disabled until connectivity returns.",
      });
    }
    if (!wasOnline.current && online) {
      setShowOfflinePanel(false);
      setToast({
        id: `online-${String(Date.now())}`,
        status: "healthy",
        title: "Connectivity restored",
        body: "Remote actions are available again after confirmation.",
      });
    }
    wasOnline.current = online;
  }, [online]);

  const breadcrumbs = breadcrumbForPath(location.pathname);
  const syncLabel = online ? "idle (local-first)" : "paused (offline)";

  return (
    <div className="hes-app">
      <SkipLink />
      <Header
        online={online}
        consoleStatus="verified"
        menuOpen={menuOpen}
        showMenuButton={!isDesktop}
        menuButtonRef={menuButtonRef}
        onMenuToggle={() => {
          setMenuOpen((open) => !open);
        }}
      />

      <div className="hes-app__body">
        {isDesktop ? (
          <aside className="hes-sidebar" aria-label="Console navigation">
            <Navigation />
          </aside>
        ) : (
          <Drawer open={menuOpen} title="HideEyeSaw navigation" onClose={closeMenu}>
            <Navigation onNavigate={closeMenu} />
          </Drawer>
        )}

        <div className="hes-main-column">
          {!online && showOfflinePanel ? (
            <div className="hes-offline-banner">
              <OfflineState
                onRetry={() => {
                  if (navigator.onLine) {
                    setShowOfflinePanel(false);
                  } else {
                    setToast({
                      id: `retry-offline-${String(Date.now())}`,
                      status: "offline",
                      title: "Still offline",
                      body: "Connectivity has not been restored.",
                    });
                  }
                }}
              />
            </div>
          ) : null}

          <div className="hes-main-header">
            <Breadcrumb items={breadcrumbs} />
          </div>

          <main
            id="hes-main-content"
            className="hes-main"
            ref={mainRef}
            tabIndex={-1}
            aria-labelledby="hes-page-heading"
          >
            <ErrorBoundary>
              <Outlet context={{ online }} />
            </ErrorBoundary>
          </main>
        </div>
      </div>

      <StatusBar online={online} fortressStatus="verified" syncLabel={syncLabel} />
      <Toast
        message={toast}
        onDismiss={() => {
          setToast(null);
        }}
      />
    </div>
  );
}
