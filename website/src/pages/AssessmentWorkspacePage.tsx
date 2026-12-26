import React, { useCallback, useEffect, useState } from 'react';
import { Lock, Play, Radar, ShieldCheck } from 'lucide-react';
import { api, ApiError } from '../lib/api';
import type { AssessmentJob, ScopeFileSummary } from '../lib/types';
import {
  EmptyState,
  ErrorBanner,
  NoticeBanner,
  OriginBadge,
  SectionHeader,
  StatusPill,
  TelemetryCard,
} from '../components/ui/Primitives';

export function AssessmentWorkspacePage({ refreshTick }: { refreshTick: number }) {
  const [scopeFiles, setScopeFiles] = useState<ScopeFileSummary[]>([]);
  const [selectedScopeFile, setSelectedScopeFile] = useState('lab/lab-scope.json');
  const [targetUrl, setTargetUrl] = useState('http://127.0.0.1:13000/');
  const [projectId, setProjectId] = useState('lab-demo');
  const [checkExposures, setCheckExposures] = useState(true);
  const [enableFixtures, setEnableFixtures] = useState(false);
  const [allowPrivate, setAllowPrivate] = useState(true);
  const [maxCycles, setMaxCycles] = useState(4);
  const [seedParamText, setSeedParamText] = useState('');

  const [preflight, setPreflight] = useState<{
    authorized: boolean;
    reason: string;
    scope_policy_digest: string;
    max_requests_budget: number;
    max_concurrency: number;
  } | null>(null);
  const [activeJobs, setActiveJobs] = useState<AssessmentJob[]>([]);
  const [sessions, setSessions] = useState<
    Array<{ scan_id: string; project_id: string; scan_date: string; target_url: string; allow_private_ips: boolean; origin: string }>
  >([]);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const load = useCallback(async () => {
    try {
      const [sRes, aRes] = await Promise.all([api.scopeFiles(), api.assessments()]);
      setScopeFiles(sRes.files);
      setActiveJobs(aRes.active_jobs);
      setSessions(aRes.sessions);
    } catch (e) {
      setError(e instanceof ApiError ? e.message : 'Failed to load assessment state.');
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load, refreshTick]);

  const parseSeedParams = (): Record<string, string> => {
    const out: Record<string, string> = {};
    seedParamText.split(',').forEach((pair) => {
      const idx = pair.indexOf('=');
      if (idx > 0) {
        out[pair.slice(0, idx).trim()] = pair.slice(idx + 1).trim();
      }
    });
    return out;
  };

  const handleValidate = async () => {
    setError(null);
    setNotice(null);
    try {
      const res = await api.validateScope({
        target_url: targetUrl,
        method: 'GET',
        scope: { scope_file: selectedScopeFile, allow_private_ips: allowPrivate },
      });
      setPreflight(res);
    } catch (e) {
      setError(e instanceof ApiError ? e.message : 'Scope validation failed.');
    }
  };

  const handleRun = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const job = await api.runAssessment({
        project_id: projectId,
        target_url: targetUrl,
        scope: { scope_file: selectedScopeFile, allow_private_ips: allowPrivate },
        check_exposures: checkExposures,
        enable_lab_fixtures: enableFixtures,
        max_cycles: maxCycles,
        seed_params: parseSeedParams(),
      });
      setNotice(`Authorized assessment ${job.scan_id} started via Adapter2PipelineRunner.`);
      await load();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to start assessment.');
    } finally {
      setBusy(false);
    }
  };

  return (
    <div>
      <SectionHeader
        eyebrow="Adapter 2 · Pre-Flight & Execution"
        title="Security Assessment Workspace"
        description="Scope authorization is validated before any request leaves the canonical RequestEngine. The UI cannot bypass backend ScopeAuthorizationPolicy."
      />

      {error ? <ErrorBanner message={error} onDismiss={() => setError(null)} /> : null}
      {notice ? <NoticeBanner tone="emerald">{notice}</NoticeBanner> : null}

      <div className="grid grid-cols-1 gap-5 xl:grid-cols-12">
        <TelemetryCard className="xl:col-span-5" glow>
          <form onSubmit={handleRun} className="space-y-4">
            <div className="flex items-center gap-2 text-sm font-semibold text-[var(--text-primary)]">
              <Lock className="h-4 w-4 text-[var(--accent-cyan)]" />
              Pre-Flight Scope Authorization
            </div>

            <label className="block text-xs">
              <span className="mb-1 block text-[var(--text-secondary)]">Explicit Scope Policy File</span>
              <select
                value={selectedScopeFile}
                onChange={(e) => setSelectedScopeFile(e.target.value)}
                className="font-mono-num w-full rounded-lg border border-[var(--border-strong)] bg-[var(--bg-canvas)] px-3 py-2 text-xs text-[var(--text-primary)]"
              >
                {scopeFiles.map((f) => (
                  <option key={f.path} value={f.path}>
                    {f.path} ({f.allowed_hosts.join(', ')})
                  </option>
                ))}
                {!scopeFiles.length ? <option value="lab/lab-scope.json">lab/lab-scope.json</option> : null}
              </select>
            </label>

            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <label className="block text-xs">
                <span className="mb-1 block text-[var(--text-secondary)]">Project ID</span>
                <input
                  value={projectId}
                  onChange={(e) => setProjectId(e.target.value)}
                  required
                  className="w-full rounded-lg border border-[var(--border-strong)] bg-[var(--bg-canvas)] px-3 py-2 text-xs text-[var(--text-primary)]"
                />
              </label>
              <label className="block text-xs">
                <span className="mb-1 block text-[var(--text-secondary)]">Planner Cycles</span>
                <input
                  type="number"
                  min={1}
                  max={16}
                  value={maxCycles}
                  onChange={(e) => setMaxCycles(Number(e.target.value))}
                  className="font-mono-num w-full rounded-lg border border-[var(--border-strong)] bg-[var(--bg-canvas)] px-3 py-2 text-xs text-[var(--text-primary)]"
                />
              </label>
            </div>

            <label className="block text-xs">
              <span className="mb-1 block text-[var(--text-secondary)]">Target URL (must match scope policy)</span>
              <input
                value={targetUrl}
                onChange={(e) => setTargetUrl(e.target.value)}
                required
                className="font-mono-num w-full rounded-lg border border-[var(--border-strong)] bg-[var(--bg-canvas)] px-3 py-2 text-xs text-[var(--text-primary)]"
              />
            </label>

            <label className="block text-xs">
              <span className="mb-1 block text-[var(--text-secondary)]">Seed Parameters (comma-separated key=value)</span>
              <input
                value={seedParamText}
                onChange={(e) => setSeedParamText(e.target.value)}
                placeholder="id=1, q=hello"
                className="font-mono-num w-full rounded-lg border border-[var(--border-strong)] bg-[var(--bg-canvas)] px-3 py-2 text-xs text-[var(--text-primary)]"
              />
            </label>

            <div className="space-y-2 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-canvas)]/60 p-3 text-xs text-[var(--text-secondary)]">
              <label className="flex items-center gap-2">
                <input type="checkbox" checked={checkExposures} onChange={(e) => setCheckExposures(e.target.checked)} />
                Screen sensitive exposures (SPA fallback signatures enforced)
              </label>
              <label className="flex items-center gap-2">
                <input type="checkbox" checked={allowPrivate} onChange={(e) => setAllowPrivate(e.target.checked)} />
                Allow private/loopback IPs (for local Docker lab)
              </label>
              <label className="flex items-center gap-2">
                <input type="checkbox" checked={enableFixtures} onChange={(e) => setEnableFixtures(e.target.checked)} />
                Enable loopback-gated lab fixture checks (CMDi / SSRF / LFI)
              </label>
            </div>

            {preflight ? (
              <div
                className={`rounded-lg border p-3 text-xs ${
                  preflight.authorized
                    ? 'border-[rgba(16,185,129,0.35)] bg-[var(--accent-emerald-soft)]'
                    : 'border-[rgba(244,63,94,0.4)] bg-[var(--accent-crimson-soft)]'
                }`}
              >
                <div className="flex items-center gap-2 font-semibold text-[var(--text-primary)]">
                  <ShieldCheck className="h-4 w-4" />
                  {preflight.authorized ? 'AUTHORIZED' : 'DENIED'}
                </div>
                <div className="mt-1 text-[var(--text-secondary)]">{preflight.reason}</div>
                <div className="font-mono-num mt-1.5 text-[10px] text-[var(--text-muted)]">
                  digest={preflight.scope_policy_digest.slice(0, 18)}… · max={preflight.max_requests_budget} req · conc={preflight.max_concurrency}
                </div>
              </div>
            ) : null}

            <div className="flex flex-wrap gap-2 pt-1">
              <button
                type="button"
                onClick={handleValidate}
                className="flex-1 rounded-lg border border-[var(--border-strong)] bg-[var(--bg-elevated)] px-3 py-2 text-xs font-medium text-[var(--text-primary)] hover:bg-[var(--bg-hover)]"
              >
                Validate Scope
              </button>
              <button
                type="submit"
                disabled={busy}
                className="inline-flex flex-1 items-center justify-center gap-1.5 rounded-lg border border-[var(--border-accent)] bg-[var(--accent-cyan-soft)] px-3 py-2 text-xs font-semibold text-[var(--accent-cyan)] hover:brightness-110 disabled:opacity-50"
              >
                <Play className="h-3.5 w-3.5" />
                {busy ? 'Starting…' : 'Launch Assessment'}
              </button>
            </div>
          </form>
        </TelemetryCard>

        <div className="space-y-4 xl:col-span-7">
          <TelemetryCard>
            <h2 className="font-display mb-3 text-sm font-semibold text-[var(--text-primary)]">
              Live & Recent Assessment Jobs ({activeJobs.length})
            </h2>
            {activeJobs.length ? (
              <div className="space-y-2.5">
                {activeJobs.map((j) => (
                  <div key={j.job_id} className="rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-elevated)]/60 p-3">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div>
                        <div className="font-mono-num text-xs font-semibold text-[var(--text-primary)]">{j.scan_id}</div>
                        <div className="font-mono-num text-[11px] text-[var(--text-muted)]">{j.target_url}</div>
                      </div>
                      <StatusPill label={j.status} pulse={j.status === 'RUNNING'} />
                    </div>
                    {j.summary ? (
                      <div className="font-mono-num mt-2 flex flex-wrap gap-3 text-[11px] text-[var(--text-secondary)]">
                        <span>assets={String(j.summary.assets ?? 0)}</span>
                        <span>findings={String(j.summary.findings ?? 0)}</span>
                        <span>candidates={String(j.summary.candidates ?? 0)}</span>
                        <span>requests={String(j.summary.requests_used ?? 0)}</span>
                      </div>
                    ) : null}
                    {j.error ? <div className="mt-2 text-xs text-[var(--accent-crimson)]">{j.error}</div> : null}
                  </div>
                ))}
              </div>
            ) : (
              <EmptyState
                title="No jobs launched in this session"
                description="Validate a target against lab/lab-scope.json and launch an authorized pipeline run."
                icon={Radar}
              />
            )}
          </TelemetryCard>

          <TelemetryCard>
            <h2 className="font-display mb-3 text-sm font-semibold text-[var(--text-primary)]">
              Persisted Assessment Sessions ({sessions.length})
            </h2>
            {sessions.length ? (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead className="border-b border-[var(--border-subtle)] text-[10px] uppercase tracking-wider text-[var(--text-muted)]">
                    <tr>
                      <th className="py-2 pr-3">Scan ID</th>
                      <th className="py-2 pr-3">Project</th>
                      <th className="py-2 pr-3">Target</th>
                      <th className="py-2">Origin</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[var(--border-subtle)]">
                    {sessions.map((s) => (
                      <tr key={s.scan_id} className="hover:bg-[var(--bg-hover)]/40">
                        <td className="font-mono-num py-2 pr-3 text-[var(--text-primary)]">{s.scan_id}</td>
                        <td className="py-2 pr-3 text-[var(--text-secondary)]">{s.project_id}</td>
                        <td className="font-mono-num max-w-[260px] truncate py-2 pr-3 text-[var(--text-muted)]">{s.target_url}</td>
                        <td className="py-2"><OriginBadge origin={s.origin} /></td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            ) : (
              <div className="py-6 text-center text-xs text-[var(--text-muted)]">No persisted sessions in current SQLite DB.</div>
            )}
          </TelemetryCard>
        </div>
      </div>
    </div>
  );
}
