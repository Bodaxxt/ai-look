import React from 'react';
import { motion } from 'framer-motion';
import {
  Activity,
  BrainCircuit,
  FileSpreadsheet,
  FlaskConical,
  KeyRound,
  LayoutDashboard,
  Network,
  PanelLeftClose,
  PanelLeftOpen,
  Radar,
  ShieldAlert,
  Target,
} from 'lucide-react';
import type { PageId } from '../../lib/types';

export interface NavItem {
  id: PageId;
  label: string;
  group: 'OPERATE' | 'INVESTIGATE' | 'GOVERN & MEASURE';
  icon: React.ComponentType<{ className?: string }>;
  hint: string;
}

export const NAV_ITEMS: NavItem[] = [
  { id: 'command', label: 'Command Center', group: 'OPERATE', icon: LayoutDashboard, hint: 'System telemetry & posture' },
  { id: 'missions', label: 'Mission Center', group: 'OPERATE', icon: Target, hint: 'Autonomous DAG & approvals' },
  { id: 'assessments', label: 'Assessments', group: 'OPERATE', icon: Radar, hint: 'Pre-flight scope & runs' },
  { id: 'app-intel', label: 'App Intelligence', group: 'INVESTIGATE', icon: Network, hint: 'State graph & HAR capture' },
  { id: 'findings', label: 'Findings & Evidence', group: 'INVESTIGATE', icon: ShieldAlert, hint: 'Confirmed vs candidates' },
  { id: 'authz', label: 'Multi-Identity Authz', group: 'INVESTIGATE', icon: KeyRound, hint: 'BOLA/BFLA matrix & specs' },
  { id: 'ai', label: 'AI Orchestration', group: 'GOVERN & MEASURE', icon: BrainCircuit, hint: 'Roles, critic & readiness' },
  { id: 'benchmarks', label: 'Benchmarks', group: 'GOVERN & MEASURE', icon: FlaskConical, hint: 'ailook-eval-v1 & Modes A-E' },
  { id: 'reports', label: 'Reports & History', group: 'GOVERN & MEASURE', icon: FileSpreadsheet, hint: 'JSON, CSV, SARIF & audit' },
];

const GROUPS: Array<NavItem['group']> = ['OPERATE', 'INVESTIGATE', 'GOVERN & MEASURE'];

export function NavigationDock({
  activePage,
  onSelect,
  collapsed,
  onToggleCollapse,
  waitingApprovals,
  mobileOpen,
  onCloseMobile,
}: {
  activePage: PageId;
  onSelect: (page: PageId) => void;
  collapsed: boolean;
  onToggleCollapse: () => void;
  waitingApprovals: number;
  mobileOpen: boolean;
  onCloseMobile: () => void;
}) {
  const renderContent = (isMobile = false) => (
    <div className="flex h-full flex-col justify-between">
      <div className="space-y-5 overflow-y-auto px-2.5 py-4">
        {GROUPS.map((group) => (
          <div key={group}>
            {!collapsed || isMobile ? (
              <div className="font-mono-num mb-2 px-2.5 text-[9.5px] font-medium uppercase tracking-[0.2em] text-[var(--text-muted)]">
                {group}
              </div>
            ) : (
              <div className="mx-auto mb-2 h-px w-6 bg-[var(--border-subtle)]" />
            )}
            <nav className="space-y-0.5" aria-label={group}>
              {NAV_ITEMS.filter((i) => i.group === group).map((item) => {
                const Icon = item.icon;
                const active = activePage === item.id;
                return (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => {
                      onSelect(item.id);
                      if (isMobile) onCloseMobile();
                    }}
                    title={collapsed && !isMobile ? item.label : item.hint}
                    className={`group relative flex w-full items-center gap-2.5 rounded-lg px-2.5 py-2 text-left text-[13px] font-medium transition-colors ${
                      active
                        ? 'text-[var(--text-primary)]'
                        : 'text-[var(--text-secondary)] hover:bg-[var(--bg-hover)]/60 hover:text-[var(--text-primary)]'
                    }`}
                  >
                    {active ? (
                      <motion.span
                        layoutId={isMobile ? 'nav-pill-mobile' : 'nav-pill'}
                        transition={{ type: 'spring', stiffness: 420, damping: 34 }}
                        className="absolute inset-0 rounded-lg border border-[var(--border-accent)] bg-[var(--accent-cyan-soft)]"
                      />
                    ) : null}
                    <Icon
                      className={`relative z-10 h-4 w-4 shrink-0 ${
                        active ? 'text-[var(--accent-cyan)]' : 'text-[var(--text-muted)] group-hover:text-[var(--text-secondary)]'
                      }`}
                    />
                    {!collapsed || isMobile ? (
                      <span className="relative z-10 flex flex-1 items-center justify-between truncate">
                        <span className="truncate">{item.label}</span>
                        {item.id === 'missions' && waitingApprovals > 0 ? (
                          <span className="font-mono-num rounded-full bg-[var(--accent-amber-soft)] px-1.5 py-0.5 text-[10px] text-[var(--accent-amber)]">
                            {waitingApprovals}
                          </span>
                        ) : null}
                      </span>
                    ) : null}
                  </button>
                );
              })}
            </nav>
          </div>
        ))}
      </div>

      <div className="border-t border-[var(--border-subtle)] p-2.5">
        {!collapsed || isMobile ? (
          <div className="mb-2 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-elevated)]/70 px-2.5 py-2 text-[10.5px] text-[var(--text-secondary)]">
            <div className="flex items-center gap-1.5 font-medium text-[var(--text-primary)]">
              <Activity className="h-3 w-3 text-[var(--accent-emerald)]" />
              Adapter 2 Active
            </div>
            <div className="mt-0.5 text-[10px] text-[var(--text-muted)]">
              AI advisory only · Fail-closed scope
            </div>
          </div>
        ) : null}
        {!isMobile ? (
          <button
            type="button"
            onClick={onToggleCollapse}
            className="flex w-full items-center justify-center gap-2 rounded-lg border border-[var(--border-subtle)] px-2 py-1.5 text-xs text-[var(--text-secondary)] hover:bg-[var(--bg-hover)] hover:text-[var(--text-primary)]"
            aria-label={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
          >
            {collapsed ? <PanelLeftOpen className="h-4 w-4" /> : <PanelLeftClose className="h-4 w-4" />}
            {!collapsed ? <span>Collapse</span> : null}
          </button>
        ) : null}
      </div>
    </div>
  );

  return (
    <>
      <aside
        className={`hidden shrink-0 border-r border-[var(--border-subtle)] bg-[var(--bg-surface)]/80 transition-[width] duration-200 md:block ${
          collapsed ? 'w-[60px]' : 'w-[228px]'
        }`}
      >
        {renderContent(false)}
      </aside>

      {mobileOpen ? (
        <div className="fixed inset-0 z-50 flex md:hidden">
          <button
            type="button"
            aria-label="Close navigation"
            className="flex-1 bg-black/60 backdrop-blur-xs"
            onClick={onCloseMobile}
          />
          <aside className="fixed inset-y-0 left-0 w-[260px] border-r border-[var(--border-strong)] bg-[var(--bg-surface)] shadow-2xl">
            {renderContent(true)}
          </aside>
        </div>
      ) : null}
    </>
  );
}
