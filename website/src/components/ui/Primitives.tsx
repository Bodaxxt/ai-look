import React from 'react';
import { motion } from 'framer-motion';
import { AlertTriangle, CheckCircle2, CloudOff, Info, Lock, ShieldAlert, ShieldCheck } from 'lucide-react';

export function AILookEmblem({ className = 'h-7 w-7' }: { className?: string }) {
  return (
    <svg
      viewBox="0 0 36 36"
      fill="none"
      xmlns="http://www.w3.org/2000/svg"
      className={className}
      aria-hidden="true"
    >
      <path d="M18 3L31 10.5V25.5L18 33L5 25.5V10.5L18 3Z" stroke="var(--accent-cyan)" strokeWidth="1.6" strokeOpacity="0.85" />
      <path d="M18 7.5L27 12.7V23.3L18 28.5L9 23.3V12.7L18 7.5Z" stroke="var(--border-strong)" strokeWidth="1.1" />
      <ellipse cx="18" cy="18" rx="6.8" ry="4.2" stroke="var(--text-primary)" strokeWidth="1.5" />
      <circle cx="18" cy="18" r="2.1" fill="var(--accent-cyan)" />
      <path d="M18 11V13.2M18 22.8V25M10.5 18H12.2M23.8 18H25.5" stroke="var(--accent-cyan)" strokeWidth="1.2" strokeLinecap="round" strokeOpacity="0.7" />
    </svg>
  );
}

export function TelemetryCard({
  children,
  className = '',
  glow = false,
}: {
  children: React.ReactNode;
  className?: string;
  glow?: boolean;
}) {
  return (
    <div
      className={`rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-surface)]/95 p-4 transition-colors duration-200 hover:border-[var(--border-strong)] ${
        glow ? 'shadow-[0_0_0_1px_rgba(34,211,238,0.16),0_12px_32px_rgba(0,0,0,0.28)]' : ''
      } ${className}`}
    >
      {children}
    </div>
  );
}

export function SectionHeader({
  eyebrow,
  title,
  description,
  actions,
}: {
  eyebrow: string;
  title: string;
  description?: string;
  actions?: React.ReactNode;
}) {
  return (
    <div className="mb-6 flex flex-col gap-3 border-b border-[var(--border-subtle)] pb-4 sm:flex-row sm:items-end sm:justify-between">
      <div>
        <div className="font-mono-num mb-1 text-[10px] font-medium uppercase tracking-[0.18em] text-[var(--accent-cyan)]">
          {eyebrow}
        </div>
        <h1 className="font-display text-2xl font-semibold tracking-tight text-[var(--text-primary)] sm:text-[26px]">
          {title}
        </h1>
        {description ? (
          <p className="mt-1 max-w-3xl text-sm text-[var(--text-secondary)]">{description}</p>
        ) : null}
      </div>
      {actions ? <div className="flex flex-wrap items-center gap-2">{actions}</div> : null}
    </div>
  );
}

type Tone = 'cyan' | 'emerald' | 'amber' | 'crimson' | 'violet' | 'slate';

const TONE_MAP: Record<Tone, string> = {
  cyan: 'border-[rgba(34,211,238,0.35)] bg-[var(--accent-cyan-soft)] text-[var(--accent-cyan)]',
  emerald: 'border-[rgba(16,185,129,0.35)] bg-[var(--accent-emerald-soft)] text-[var(--accent-emerald)]',
  amber: 'border-[rgba(245,158,11,0.35)] bg-[var(--accent-amber-soft)] text-[var(--accent-amber)]',
  crimson: 'border-[rgba(244,63,94,0.38)] bg-[var(--accent-crimson-soft)] text-[var(--accent-crimson)]',
  violet: 'border-[rgba(167,139,250,0.38)] bg-[var(--accent-violet-soft)] text-[var(--accent-violet)]',
  slate: 'border-[var(--border-strong)] bg-[var(--bg-elevated)] text-[var(--text-secondary)]',
};

export function toneForStatus(status: string): Tone {
  const s = (status || '').toUpperCase();
  if (['VERIFIED', 'COMPLETED', 'AUTHORIZED', 'PRESENT', 'CONFIGURED_AND_TESTED', 'LIVE_ENGINE_ACTIVE', 'OK', 'CONNECTED', 'FIXED', 'APPROVED'].includes(s)) {
    return 'emerald';
  }
  if (['RUNNING', 'LEASED', 'READY', 'IN_PROGRESS', 'ACTIVE'].includes(s)) {
    return 'cyan';
  }
  if (['WAITING_APPROVAL', 'PAUSED', 'INCONCLUSIVE', 'MISSING_PREREQUISITES', 'UNVERIFIED', 'CANDIDATE', 'MEDIUM', 'INTERRUPTED', 'REOPENED', 'PRE_DEPLOYMENT_SEPARATED', 'CONTINUOUS_SEPARATED'].includes(s)) {
    return 'amber';
  }
  if (['FAILED', 'CRITICAL', 'HIGH', 'BLOCKED', 'DENIED', 'REJECTED', 'CANCELLED', 'UNAUTHORIZED_CROSS_USER_ACCESS', 'ROLE_ESCALATION_BFLA', 'FORBIDDEN'].includes(s)) {
    return 'crimson';
  }
  if (['ADVISORY', 'AI_ONLY', 'SCRIPTED_REFERENCE_HARNESS'].includes(s)) {
    return 'violet';
  }
  return 'slate';
}

export function StatusPill({
  label,
  tone,
  pulse = false,
}: {
  label: string;
  tone?: Tone;
  pulse?: boolean;
}) {
  const resolved = tone ?? toneForStatus(label);
  return (
    <span
      className={`font-mono-num inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-[10px] font-medium uppercase tracking-wider ${TONE_MAP[resolved]}`}
    >
      <span
        className={`h-1.5 w-1.5 rounded-full bg-current ${pulse ? 'animate-radar-pulse' : ''}`}
      />
      {label.replace(/_/g, ' ')}
    </span>
  );
}

export function OriginBadge({ origin }: { origin?: string }) {
  const val = (origin || 'UNKNOWN').toUpperCase();
  if (val === 'LIVE_CORE_DB') {
    return <StatusPill label="LIVE CORE DB" tone="emerald" />;
  }
  if (val === 'ARTIFACT_REPORT') {
    return <StatusPill label="ARTIFACT REPORT" tone="cyan" />;
  }
  if (val === 'SCRIPTED_REFERENCE_HARNESS') {
    return <StatusPill label="SCRIPTED HARNESS" tone="violet" />;
  }
  if (val === 'ACCESS_RESTRICTED_UNAVAILABLE' || val === 'UNAVAILABLE') {
    return <StatusPill label="UNAVAILABLE" tone="slate" />;
  }
  return <StatusPill label={val} tone="amber" />;
}

export function BudgetArc({
  used,
  max,
  label,
}: {
  used: number;
  max: number;
  label: string;
}) {
  const safeMax = Math.max(1, max);
  const pct = Math.min(1, Math.max(0, used / safeMax));
  const r = 34;
  const circ = 2 * Math.PI * r;
  const offset = circ * (1 - pct);
  const color = pct > 0.9 ? 'var(--accent-crimson)' : pct > 0.7 ? 'var(--accent-amber)' : 'var(--accent-cyan)';

  return (
    <div className="flex items-center gap-3">
      <div className="relative h-20 w-20 shrink-0">
        <svg viewBox="0 0 80 80" className="h-full w-full -rotate-90">
          <circle cx="40" cy="40" r={r} fill="none" stroke="var(--bg-elevated)" strokeWidth="7" />
          <motion.circle
            cx="40"
            cy="40"
            r={r}
            fill="none"
            stroke={color}
            strokeWidth="7"
            strokeLinecap="round"
            strokeDasharray={circ}
            initial={{ strokeDashoffset: circ }}
            animate={{ strokeDashoffset: offset }}
            transition={{ duration: 0.65, ease: 'easeOut' }}
          />
        </svg>
        <div className="font-mono-num absolute inset-0 flex flex-col items-center justify-center text-xs font-semibold text-[var(--text-primary)]">
          <span>{Math.round(pct * 100)}%</span>
        </div>
      </div>
      <div className="min-w-0">
        <div className="text-[11px] uppercase tracking-wider text-[var(--text-muted)]">{label}</div>
        <div className="font-mono-num mt-0.5 text-lg font-semibold text-[var(--text-primary)]">
          {used} <span className="text-xs font-normal text-[var(--text-muted)]">/ {max}</span>
        </div>
      </div>
    </div>
  );
}

export function CoverageHonestyBar({
  tested,
  untested,
}: {
  tested: string[];
  untested: string[];
}) {
  const total = Math.max(1, tested.length + untested.length);
  const pct = Math.round((tested.length / total) * 100);
  return (
    <div className="space-y-2.5">
      <div className="flex items-center justify-between text-xs">
        <span className="flex items-center gap-1.5 font-medium text-[var(--text-primary)]">
          {untested.length > 0 ? (
            <AlertTriangle className="h-3.5 w-3.5 text-[var(--accent-amber)]" />
          ) : (
            <ShieldCheck className="h-3.5 w-3.5 text-[var(--accent-emerald)]" />
          )}
          Coverage Honesty ({tested.length}/{tested.length + untested.length} families)
        </span>
        <span className="font-mono-num text-[var(--text-secondary)]">{pct}%</span>
      </div>
      <div className="h-2 w-full overflow-hidden rounded-full bg-[var(--bg-elevated)]">
        <motion.div
          className="h-full rounded-full bg-[var(--accent-emerald)]"
          initial={{ width: 0 }}
          animate={{ width: `${pct}%` }}
          transition={{ duration: 0.5 }}
        />
      </div>
      {untested.length > 0 ? (
        <p className="text-[11px] text-[var(--text-secondary)]">
          Untested families remain explicit so a completed mission never implies full vulnerability coverage.
        </p>
      ) : null}
      <div className="flex flex-wrap gap-1.5">
        {tested.map((f) => (
          <span key={f} className="font-mono-num rounded border border-[rgba(16,185,129,0.3)] bg-[var(--accent-emerald-soft)] px-1.5 py-0.5 text-[10px] text-[var(--accent-emerald)]">
            {f}
          </span>
        ))}
        {untested.slice(0, 10).map((f) => (
          <span key={f} className="font-mono-num rounded border border-[var(--border-subtle)] bg-[var(--bg-elevated)] px-1.5 py-0.5 text-[10px] text-[var(--text-muted)]">
            {f}
          </span>
        ))}
        {untested.length > 10 ? (
          <span className="font-mono-num px-1 py-0.5 text-[10px] text-[var(--text-muted)]">
            +{untested.length - 10} untested
          </span>
        ) : null}
      </div>
    </div>
  );
}

export function EmptyState({
  title,
  description,
  icon: Icon = Info,
  action,
}: {
  title: string;
  description: string;
  icon?: React.ComponentType<{ className?: string }>;
  action?: React.ReactNode;
}) {
  return (
    <div className="flex flex-col items-center justify-center rounded-xl border border-dashed border-[var(--border-strong)] bg-[var(--bg-surface)]/50 px-6 py-12 text-center">
      <div className="mb-3 rounded-xl border border-[var(--border-subtle)] bg-[var(--bg-elevated)] p-3 text-[var(--text-muted)]">
        <Icon className="h-5 w-5" />
      </div>
      <h3 className="font-display text-base font-medium text-[var(--text-primary)]">{title}</h3>
      <p className="mt-1 max-w-md text-xs text-[var(--text-secondary)]">{description}</p>
      {action ? <div className="mt-4">{action}</div> : null}
    </div>
  );
}

export function ErrorBanner({ message, onDismiss }: { message: string; onDismiss?: () => void }) {
  return (
    <div
      role="alert"
      className="mb-4 flex items-start justify-between gap-3 rounded-lg border border-[rgba(244,63,94,0.4)] bg-[var(--accent-crimson-soft)] px-4 py-3 text-xs text-[var(--text-primary)]"
    >
      <div className="flex items-start gap-2">
        <ShieldAlert className="mt-0.5 h-4 w-4 shrink-0 text-[var(--accent-crimson)]" />
        <span>{message}</span>
      </div>
      {onDismiss ? (
        <button type="button" onClick={onDismiss} className="text-[var(--text-secondary)] hover:text-[var(--text-primary)]">
          Dismiss
        </button>
      ) : null}
    </div>
  );
}

export function NoticeBanner({
  tone = 'cyan',
  children,
}: {
  tone?: 'cyan' | 'amber' | 'emerald' | 'violet';
  children: React.ReactNode;
}) {
  const Icon = tone === 'emerald' ? CheckCircle2 : tone === 'amber' ? AlertTriangle : tone === 'violet' ? Lock : Info;
  const color =
    tone === 'emerald'
      ? 'border-[rgba(16,185,129,0.3)] bg-[var(--accent-emerald-soft)] text-[var(--accent-emerald)]'
      : tone === 'amber'
        ? 'border-[rgba(245,158,11,0.3)] bg-[var(--accent-amber-soft)] text-[var(--accent-amber)]'
        : tone === 'violet'
          ? 'border-[rgba(167,139,250,0.35)] bg-[var(--accent-violet-soft)] text-[var(--accent-violet)]'
          : 'border-[rgba(34,211,238,0.28)] bg-[var(--accent-cyan-soft)] text-[var(--accent-cyan)]';
  return (
    <div className={`mb-4 flex items-start gap-2.5 rounded-lg border px-3.5 py-2.5 text-xs ${color}`}>
      <Icon className="mt-0.5 h-4 w-4 shrink-0" />
      <div className="text-[var(--text-primary)]">{children}</div>
    </div>
  );
}

export function BackendOfflineBanner({ onRetry }: { onRetry: () => void }) {
  return (
    <div
      role="alert"
      className="mb-5 flex flex-wrap items-center justify-between gap-3 rounded-xl border border-[rgba(244,63,94,0.45)] bg-[var(--accent-crimson-soft)] px-4 py-3 text-xs"
    >
      <div className="flex items-center gap-2.5 text-[var(--text-primary)]">
        <CloudOff className="h-4 w-4 text-[var(--accent-crimson)]" />
        <span>
          <strong>Backend unavailable.</strong> Start the loopback API with{' '}
          <code className="font-mono-num rounded bg-[var(--bg-canvas)] px-1.5 py-0.5 text-[11px]">
            python -m api.server
          </code>{' '}
          on <code className="font-mono-num">127.0.0.1:8420</code>.
        </span>
      </div>
      <button
        type="button"
        onClick={onRetry}
        className="rounded-md border border-[var(--border-strong)] bg-[var(--bg-surface)] px-3 py-1.5 font-medium text-[var(--text-primary)] hover:bg-[var(--bg-hover)]"
      >
        Retry Connection
      </button>
    </div>
  );
}
