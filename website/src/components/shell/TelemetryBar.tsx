import React from 'react';
import { Lock, Menu, Moon, Search, Sun } from 'lucide-react';
import type { ConnectionState } from '../../lib/types';
import { AILookEmblem } from '../ui/Primitives';

export function TelemetryBar({
  connectionState,
  theme,
  onToggleTheme,
  onOpenPalette,
  onOpenMobileNav,
  activeJobs,
}: {
  connectionState: ConnectionState;
  theme: 'dark' | 'light';
  onToggleTheme: () => void;
  onOpenPalette: () => void;
  onOpenMobileNav: () => void;
  activeJobs: number;
}) {
  const connLabel =
    connectionState === 'connected'
      ? 'CONNECTED · SSE'
      : connectionState === 'reconnecting'
        ? 'RECONNECTING'
        : connectionState === 'unavailable'
          ? 'BACKEND UNAVAILABLE'
          : 'DISCONNECTED';

  const connColor =
    connectionState === 'connected'
      ? 'border-[rgba(16,185,129,0.35)] bg-[var(--accent-emerald-soft)] text-[var(--accent-emerald)]'
      : connectionState === 'reconnecting'
        ? 'border-[rgba(245,158,11,0.35)] bg-[var(--accent-amber-soft)] text-[var(--accent-amber)]'
        : 'border-[rgba(244,63,94,0.4)] bg-[var(--accent-crimson-soft)] text-[var(--accent-crimson)]';

  return (
    <header className="glass-panel sticky top-0 z-30 flex h-14 items-center justify-between gap-3 border-b border-[var(--border-subtle)] px-3 sm:px-5">
      <div className="flex items-center gap-3">
        <button
          type="button"
          onClick={onOpenMobileNav}
          className="rounded-lg border border-[var(--border-subtle)] p-1.5 text-[var(--text-secondary)] hover:bg-[var(--bg-hover)] md:hidden"
          aria-label="Open navigation"
        >
          <Menu className="h-4 w-4" />
        </button>
        <div className="flex items-center gap-2.5">
          <AILookEmblem className="h-7 w-7 shrink-0" />
          <div className="leading-tight">
            <div className="font-display text-[15px] font-bold tracking-tight text-[var(--text-primary)]">
              AI LOOK
            </div>
            <div className="font-mono-num hidden text-[9.5px] uppercase tracking-[0.16em] text-[var(--text-muted)] sm:block">
              Autonomous Security Platform
            </div>
          </div>
        </div>
      </div>

      <div className="flex items-center gap-2">
        <button
          type="button"
          onClick={onOpenPalette}
          className="hidden items-center gap-2 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-elevated)]/70 px-3 py-1.5 text-xs text-[var(--text-secondary)] hover:border-[var(--border-strong)] hover:text-[var(--text-primary)] lg:flex"
        >
          <Search className="h-3.5 w-3.5" />
          <span>Jump to workspace…</span>
          <kbd className="font-mono-num ml-2 rounded border border-[var(--border-strong)] bg-[var(--bg-surface)] px-1.5 py-0.5 text-[9.5px] text-[var(--text-muted)]">
            Ctrl K
          </kbd>
        </button>

        {activeJobs > 0 ? (
          <span className="font-mono-num hidden items-center gap-1.5 rounded-full border border-[rgba(34,211,238,0.38)] bg-[var(--accent-cyan-soft)] px-2.5 py-1 text-[10px] font-medium uppercase tracking-wider text-[var(--accent-cyan)] sm:inline-flex">
            <span className="h-1.5 w-1.5 animate-radar-pulse rounded-full bg-current" />
            {activeJobs} Running
          </span>
        ) : null}

        <span
          title="Backend bound strictly to 127.0.0.1 loopback with fail-closed ScopeEngine"
          className="font-mono-num hidden items-center gap-1 rounded-full border border-[var(--border-subtle)] bg-[var(--bg-elevated)] px-2.5 py-1 text-[10px] text-[var(--text-secondary)] sm:inline-flex"
        >
          <Lock className="h-3 w-3 text-[var(--accent-cyan)]" />
          127.0.0.1
        </span>

        <span className={`font-mono-num inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 text-[10px] font-medium tracking-wider ${connColor}`}>
          <span className={`h-1.5 w-1.5 rounded-full bg-current ${connectionState === 'connected' ? '' : 'animate-radar-pulse'}`} />
          <span className="hidden sm:inline">{connLabel}</span>
          <span className="sm:hidden">{connectionState === 'connected' ? 'LIVE' : 'OFFLINE'}</span>
        </span>

        <button
          type="button"
          onClick={onToggleTheme}
          aria-label="Toggle color theme"
          className="rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-elevated)]/70 p-2 text-[var(--text-secondary)] hover:border-[var(--border-strong)] hover:text-[var(--text-primary)]"
        >
          {theme === 'dark' ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}
        </button>
      </div>
    </header>
  );
}
