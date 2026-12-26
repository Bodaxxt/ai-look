import React, { useCallback, useEffect, useState } from 'react';
import { AnimatePresence, MotionConfig, motion } from 'framer-motion';
import { api } from './lib/api';
import { useEventStream } from './lib/useEventStream';
import type { HealthResponse, OverviewResponse, PageId } from './lib/types';
import { NavigationDock } from './components/shell/NavigationDock';
import { TelemetryBar } from './components/shell/TelemetryBar';
import { CommandPalette } from './components/shell/CommandPalette';
import { BackendOfflineBanner } from './components/ui/Primitives';
import { CommandCenterPage } from './pages/CommandCenterPage';
import { MissionCenterPage } from './pages/MissionCenterPage';
import { AssessmentWorkspacePage } from './pages/AssessmentWorkspacePage';
import { ApplicationIntelligencePage } from './pages/ApplicationIntelligencePage';
import { FindingsEvidencePage } from './pages/FindingsEvidencePage';
import { AuthzMatrixPage } from './pages/AuthzMatrixPage';
import { AIOrchestrationPage } from './pages/AIOrchestrationPage';
import { BenchmarkCenterPage } from './pages/BenchmarkCenterPage';
import { ReportsHistoryPage } from './pages/ReportsHistoryPage';

export function App() {
  const [activePage, setActivePage] = useState<PageId>('command');
  const [selectedMissionId, setSelectedMissionId] = useState<string | null>(null);
  const [theme, setTheme] = useState<'dark' | 'light'>('dark');
  const [collapsed, setCollapsed] = useState(false);
  const [mobileOpen, setMobileOpen] = useState(false);
  const [paletteOpen, setPaletteOpen] = useState(false);

  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [overview, setOverview] = useState<OverviewResponse | null>(null);
  const [backendOffline, setBackendOffline] = useState(false);
  const [refreshTick, setRefreshTick] = useState(0);

  const fetchCoreState = useCallback(async () => {
    try {
      const [h, o] = await Promise.all([api.health(), api.overview()]);
      setHealth(h);
      setOverview(o);
      setBackendOffline(false);
    } catch {
      setBackendOffline(true);
    }
  }, []);

  const handleLiveEvent = useCallback(() => {
    setRefreshTick((t) => t + 1);
    void fetchCoreState();
  }, [fetchCoreState]);

  const { connectionState } = useEventStream(handleLiveEvent);

  useEffect(() => {
    document.documentElement.setAttribute('data-theme', theme);
  }, [theme]);

  useEffect(() => {
    void fetchCoreState();
  }, [fetchCoreState]);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setPaletteOpen((v) => !v);
      } else if (e.key === 'Escape') {
        setPaletteOpen(false);
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, []);

  const handleSelectMission = (missionId: string) => {
    setSelectedMissionId(missionId);
    setActivePage('missions');
  };

  return (
    <MotionConfig reducedMotion="user">
      <div className="blueprint-canvas flex min-h-screen flex-col text-[var(--text-primary)]">
        <TelemetryBar
          connectionState={backendOffline ? 'unavailable' : connectionState}
          theme={theme}
          onToggleTheme={() => setTheme((t) => (t === 'dark' ? 'light' : 'dark'))}
          onOpenPalette={() => setPaletteOpen(true)}
          onOpenMobileNav={() => setMobileOpen(true)}
          activeJobs={health?.active_background_jobs ?? 0}
        />

        <div className="flex flex-1 overflow-hidden">
          <NavigationDock
            activePage={activePage}
            onSelect={setActivePage}
            collapsed={collapsed}
            onToggleCollapse={() => setCollapsed((c) => !c)}
            waitingApprovals={overview?.counts.waiting_approvals ?? 0}
            mobileOpen={mobileOpen}
            onCloseMobile={() => setMobileOpen(false)}
          />

          <main className="flex-1 overflow-y-auto px-4 py-5 sm:px-6 lg:px-8">
            <div className="mx-auto max-w-[1440px]">
              {backendOffline ? <BackendOfflineBanner onRetry={() => void fetchCoreState()} /> : null}

              <AnimatePresence mode="wait">
                <motion.div
                  key={activePage}
                  initial={{ opacity: 0, y: 8 }}
                  animate={{ opacity: 1, y: 0 }}
                  exit={{ opacity: 0, y: -6 }}
                  transition={{ duration: 0.16, ease: 'easeOut' }}
                >
                  {activePage === 'command' ? (
                    <CommandCenterPage
                      health={health}
                      overview={overview}
                      onNavigate={setActivePage}
                      onSelectMission={handleSelectMission}
                    />
                  ) : null}
                  {activePage === 'missions' ? (
                    <MissionCenterPage initialMissionId={selectedMissionId} refreshTick={refreshTick} />
                  ) : null}
                  {activePage === 'assessments' ? (
                    <AssessmentWorkspacePage refreshTick={refreshTick} />
                  ) : null}
                  {activePage === 'app-intel' ? (
                    <ApplicationIntelligencePage refreshTick={refreshTick} />
                  ) : null}
                  {activePage === 'findings' ? (
                    <FindingsEvidencePage refreshTick={refreshTick} />
                  ) : null}
                  {activePage === 'authz' ? <AuthzMatrixPage /> : null}
                  {activePage === 'ai' ? <AIOrchestrationPage /> : null}
                  {activePage === 'benchmarks' ? <BenchmarkCenterPage /> : null}
                  {activePage === 'reports' ? <ReportsHistoryPage refreshTick={refreshTick} /> : null}
                </motion.div>
              </AnimatePresence>
            </div>
          </main>
        </div>

        <CommandPalette open={paletteOpen} onClose={() => setPaletteOpen(false)} onSelectPage={setActivePage} />
      </div>
    </MotionConfig>
  );
}
