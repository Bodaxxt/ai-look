import React, { useCallback, useEffect, useState } from 'react';
import {
  CheckCircle2,
  Pause,
  Play,
  Plus,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Square,
  Target,
} from 'lucide-react';
import { api, ApiError } from '../lib/api';
import type {
  MissionDetailResponse,
  MissionOverviewRecord,
  MissionTaskNode,
  ScopeFileSummary,
} from '../lib/types';
import { MissionDagCanvas } from '../components/visualizations/MissionDagCanvas';
import { InspectorDrawer } from '../components/shell/InspectorDrawer';
import {
  BudgetArc,
  CoverageHonestyBar,
  EmptyState,
  ErrorBanner,
  NoticeBanner,
  SectionHeader,
  StatusPill,
  TelemetryCard,
} from '../components/ui/Primitives';

const CAPABILITY_OPTIONS = [
  'surface.discover',
  'headers.assess',
  'exposure.assess',
  'cors.assess',
  'sqli.assess',
  'xss.assess',
  'authz.matrix',
  'nuclei.scan',
];

export function MissionCenterPage({
  initialMissionId,
  refreshTick,
}: {
  initialMissionId?: string | null;
  refreshTick: number;
}) {
  const [missions, setMissions] = useState<MissionOverviewRecord[]>([]);
  const [selectedId, setSelectedId] = useState<string | null>(initialMissionId ?? null);
  const [detail, setDetail] = useState<MissionDetailResponse | null>(null);
  const [scopeFiles, setScopeFiles] = useState<ScopeFileSummary[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const [showCreate, setShowCreate] = useState(false);
  const [formProject, setFormProject] = useState('lab-demo');
  const [formTarget, setFormTarget] = useState('http://127.0.0.1:13000/');
  const [formObjective, setFormObjective] = useState('Discover surface and inspect defensive headers');
  const [formScopeFile, setFormScopeFile] = useState('lab/lab-scope.json');
  const [formBudget, setFormBudget] = useState(40);
  const [formCaps, setFormCaps] = useState<string[]>(['surface.discover', 'headers.assess']);
  const [formAllowPrivate, setFormAllowPrivate] = useState(true);
  const [dryRunResult, setDryRunResult] = useState<{ authorized: boolean; reason: string; scope_policy_digest: string } | null>(null);

  const [inspectedTask, setInspectedTask] = useState<MissionTaskNode | null>(null);

  const loadList = useCallback(async () => {
    try {
      const [mRes, sRes] = await Promise.all([api.missions(), api.scopeFiles()]);
      setMissions(mRes.missions);
      setScopeFiles(sRes.files);
      if (sRes.files.length && !formScopeFile) {
        setFormScopeFile(sRes.files[0].path);
      }
      if (!selectedId && mRes.missions.length) {
        setSelectedId(initialMissionId || mRes.missions[0].mission_id);
      }
    } catch (e) {
      setError(e instanceof ApiError ? e.message : 'Unable to load missions.');
    }
  }, [initialMissionId, selectedId, formScopeFile]);

  const loadDetail = useCallback(async (id: string) => {
    try {
      const d = await api.missionDetail(id);
      setDetail(d);
    } catch (e) {
      setError(e instanceof ApiError ? e.message : 'Unable to load mission detail.');
    }
  }, []);

  useEffect(() => {
    void loadList();
  }, [loadList, refreshTick]);

  useEffect(() => {
    if (initialMissionId) setSelectedId(initialMissionId);
  }, [initialMissionId]);

  useEffect(() => {
    if (selectedId) void loadDetail(selectedId);
  }, [selectedId, loadDetail, refreshTick]);

  const scopePayload = () => ({
    scope_file: formScopeFile || null,
    allow_private_ips: formAllowPrivate,
  });

  const handleDryRunScope = async () => {
    setError(null);
    try {
      const res = await api.validateScope({
        target_url: formTarget,
        method: 'GET',
        scope: scopePayload(),
      });
      setDryRunResult({ authorized: res.authorized, reason: res.reason, scope_policy_digest: res.scope_policy_digest });
    } catch (e) {
      setError(e instanceof ApiError ? e.message : 'Scope validation failed.');
    }
  };

  const handleCreateMission = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const created = await api.createMission({
        project_id: formProject,
        target_url: formTarget,
        objective: formObjective,
        scope: scopePayload(),
        capabilities: formCaps,
        max_request_budget: formBudget,
        enable_lab_fixtures: false,
        auto_run: false,
        max_cycles: 6,
      });
      setShowCreate(false);
      setDryRunResult(null);
      setSelectedId(created.mission_overview.mission_id);
      setDetail(created);
      setNotice(`Mission ${created.mission_overview.mission_id} persisted to MissionStore with ${created.task_dag.length} DAG tasks.`);
      await loadList();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Mission creation failed.');
    } finally {
      setBusy(false);
    }
  };

  const handleRunMission = async () => {
    if (!detail) return;
    setBusy(true);
    setError(null);
    try {
      await api.runMission(detail.mission_overview.mission_id, {
        scope: scopePayload(),
        max_cycles: 6,
        enable_lab_fixtures: false,
      });
      setNotice(`Mission ${detail.mission_overview.mission_id} launched on backend worker loop.`);
      setTimeout(() => void loadDetail(detail.mission_overview.mission_id), 400);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to launch mission.');
    } finally {
      setBusy(false);
    }
  };

  const handleTransition = async (target: string) => {
    if (!detail) return;
    setError(null);
    try {
      const next = await api.transitionMission(detail.mission_overview.mission_id, target, `Web operator -> ${target}`);
      setDetail(next);
      setNotice(`Mission status updated to ${target}.`);
      await loadList();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Invalid transition.');
    }
  };

  const handleApprove = async (taskId: string) => {
    if (!detail) return;
    setError(null);
    try {
      await api.approveTask(detail.mission_overview.mission_id, taskId, 'Approved via AI Look Web Console');
      setNotice(`Task ${taskId} approved and moved to READY.`);
      await loadDetail(detail.mission_overview.mission_id);
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Approval failed.');
    }
  };

  const ov = detail?.mission_overview;

  return (
    <div>
      <SectionHeader
        eyebrow="Phase 21 · MissionController"
        title="Autonomous Mission Center"
        description="Persistent SQLite task DAGs with CAS leases, scope-digest drift protection, human approval gates, and explicit coverage honesty."
        actions={
          <>
            <button
              type="button"
              onClick={() => void loadList()}
              className="inline-flex items-center gap-1.5 rounded-lg border border-[var(--border-strong)] bg-[var(--bg-elevated)] px-3 py-2 text-xs text-[var(--text-primary)] hover:bg-[var(--bg-hover)]"
            >
              <RefreshCw className="h-3.5 w-3.5" />
              Refresh
            </button>
            <button
              type="button"
              onClick={() => setShowCreate((v) => !v)}
              className="inline-flex items-center gap-1.5 rounded-lg border border-[var(--border-accent)] bg-[var(--accent-cyan-soft)] px-3.5 py-2 text-xs font-semibold text-[var(--accent-cyan)] hover:brightness-110"
            >
              <Plus className="h-3.5 w-3.5" />
              Create Mission
            </button>
          </>
        }
      />

      {error ? <ErrorBanner message={error} onDismiss={() => setError(null)} /> : null}
      {notice ? <NoticeBanner tone="emerald">{notice}</NoticeBanner> : null}

      {showCreate ? (
        <TelemetryCard className="mb-6" glow>
          <form onSubmit={handleCreateMission} className="space-y-4">
            <div className="flex items-center justify-between">
              <h2 className="font-display text-base font-semibold text-[var(--text-primary)]">
                Create Authorized Mission
              </h2>
              <button type="button" onClick={() => setShowCreate(false)} className="text-xs text-[var(--text-muted)] hover:text-[var(--text-primary)]">
                Cancel
              </button>
            </div>
            <div className="grid grid-cols-1 gap-3 md:grid-cols-2 lg:grid-cols-4">
              <label className="block text-xs">
                <span className="mb-1 block text-[var(--text-secondary)]">Project ID</span>
                <input
                  value={formProject}
                  onChange={(e) => setFormProject(e.target.value)}
                  required
                  className="w-full rounded-lg border border-[var(--border-strong)] bg-[var(--bg-canvas)] px-3 py-2 text-xs text-[var(--text-primary)]"
                />
              </label>
              <label className="block text-xs lg:col-span-2">
                <span className="mb-1 block text-[var(--text-secondary)]">Authorized Target URL</span>
                <input
                  value={formTarget}
                  onChange={(e) => setFormTarget(e.target.value)}
                  required
                  className="font-mono-num w-full rounded-lg border border-[var(--border-strong)] bg-[var(--bg-canvas)] px-3 py-2 text-xs text-[var(--text-primary)]"
                />
              </label>
              <label className="block text-xs">
                <span className="mb-1 block text-[var(--text-secondary)]">Request Budget</span>
                <input
                  type="number"
                  min={1}
                  max={200}
                  value={formBudget}
                  onChange={(e) => setFormBudget(Number(e.target.value))}
                  className="font-mono-num w-full rounded-lg border border-[var(--border-strong)] bg-[var(--bg-canvas)] px-3 py-2 text-xs text-[var(--text-primary)]"
                />
              </label>
            </div>
            <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
              <label className="block text-xs">
                <span className="mb-1 block text-[var(--text-secondary)]">Mission Objective</span>
                <input
                  value={formObjective}
                  onChange={(e) => setFormObjective(e.target.value)}
                  required
                  className="w-full rounded-lg border border-[var(--border-strong)] bg-[var(--bg-canvas)] px-3 py-2 text-xs text-[var(--text-primary)]"
                />
              </label>
              <label className="block text-xs">
                <span className="mb-1 block text-[var(--text-secondary)]">Scope Policy File</span>
                <select
                  value={formScopeFile}
                  onChange={(e) => setFormScopeFile(e.target.value)}
                  className="font-mono-num w-full rounded-lg border border-[var(--border-strong)] bg-[var(--bg-canvas)] px-3 py-2 text-xs text-[var(--text-primary)]"
                >
                  {scopeFiles.map((f) => (
                    <option key={f.path} value={f.path}>
                      {f.path} (max {f.max_requests_budget} req)
                    </option>
                  ))}
                  {!scopeFiles.length ? <option value="lab/lab-scope.json">lab/lab-scope.json</option> : null}
                </select>
              </label>
            </div>
            <div>
              <div className="mb-1.5 text-xs text-[var(--text-secondary)]">Initial DAG Capabilities</div>
              <div className="flex flex-wrap gap-2">
                {CAPABILITY_OPTIONS.map((cap) => {
                  const checked = formCaps.includes(cap);
                  return (
                    <button
                      key={cap}
                      type="button"
                      onClick={() =>
                        setFormCaps((prev) =>
                          prev.includes(cap) ? prev.filter((c) => c !== cap) : [...prev, cap],
                        )
                      }
                      className={`font-mono-num rounded-md border px-2.5 py-1 text-[11px] transition ${
                        checked
                          ? 'border-[var(--border-accent)] bg-[var(--accent-cyan-soft)] text-[var(--accent-cyan)]'
                          : 'border-[var(--border-subtle)] bg-[var(--bg-elevated)] text-[var(--text-muted)]'
                      }`}
                    >
                      {cap}
                    </button>
                  );
                })}
              </div>
            </div>
            <div className="flex flex-wrap items-center justify-between gap-3 pt-1">
              <label className="inline-flex items-center gap-2 text-xs text-[var(--text-secondary)]">
                <input
                  type="checkbox"
                  checked={formAllowPrivate}
                  onChange={(e) => setFormAllowPrivate(e.target.checked)}
                />
                Allow loopback/private lab IPs (127.0.0.1 Docker Lab)
              </label>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={handleDryRunScope}
                  className="rounded-lg border border-[var(--border-strong)] bg-[var(--bg-elevated)] px-3 py-2 text-xs text-[var(--text-primary)] hover:bg-[var(--bg-hover)]"
                >
                  Check Scope First
                </button>
                <button
                  type="submit"
                  disabled={busy}
                  className="rounded-lg border border-[var(--border-accent)] bg-[var(--accent-cyan-soft)] px-4 py-2 text-xs font-semibold text-[var(--accent-cyan)] hover:brightness-110 disabled:opacity-50"
                >
                  {busy ? 'Persisting…' : 'Create Mission'}
                </button>
              </div>
            </div>
            {dryRunResult ? (
              <NoticeBanner tone={dryRunResult.authorized ? 'emerald' : 'amber'}>
                <strong>{dryRunResult.authorized ? 'AUTHORIZED' : 'DENIED'}:</strong> {dryRunResult.reason}{' '}
                <span className="font-mono-num text-[10px] opacity-80">
                  digest={dryRunResult.scope_policy_digest.slice(0, 14)}…
                </span>
              </NoticeBanner>
            ) : null}
          </form>
        </TelemetryCard>
      ) : null}

      <div className="grid grid-cols-1 gap-4 lg:grid-cols-12">
        {/* Mission selector rail */}
        <TelemetryCard className="lg:col-span-3">
          <div className="font-mono-num mb-3 text-[10px] uppercase tracking-[0.16em] text-[var(--text-muted)]">
            Persisted Missions ({missions.length})
          </div>
          {missions.length ? (
            <div className="space-y-2">
              {missions.map((m) => (
                <button
                  key={m.mission_id}
                  type="button"
                  onClick={() => setSelectedId(m.mission_id)}
                  className={`w-full rounded-lg border px-3 py-2.5 text-left transition ${
                    selectedId === m.mission_id
                      ? 'border-[var(--border-accent)] bg-[var(--accent-cyan-soft)]/50'
                      : 'border-[var(--border-subtle)] bg-[var(--bg-elevated)]/40 hover:border-[var(--border-strong)]'
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono-num truncate text-xs font-semibold text-[var(--text-primary)]">
                      {m.mission_id}
                    </span>
                    <StatusPill label={m.status} pulse={m.status === 'RUNNING'} />
                  </div>
                  <div className="mt-1 truncate text-[11px] text-[var(--text-muted)]">{m.target_url}</div>
                  <div className="font-mono-num mt-1 text-[10px] text-[var(--text-secondary)]">
                    cycle {m.active_cycle} · ckpt {m.checkpoint_seq}
                  </div>
                </button>
              ))}
            </div>
          ) : (
            <EmptyState title="No missions" description="Create your first mission to inspect its DAG." icon={Target} />
          )}
        </TelemetryCard>

        {/* Active Mission Detail */}
        <div className="space-y-4 lg:col-span-9">
          {detail && ov ? (
            <>
              <TelemetryCard>
                <div className="flex flex-col gap-4 sm:flex-row sm:items-start sm:justify-between">
                  <div className="min-w-0">
                    <div className="flex flex-wrap items-center gap-2">
                      <h2 className="font-display text-xl font-semibold text-[var(--text-primary)]">{ov.mission_id}</h2>
                      <StatusPill label={ov.status} pulse={ov.status === 'RUNNING'} />
                    </div>
                    <p className="mt-1 text-xs text-[var(--text-secondary)]">{ov.objective}</p>
                    <div className="font-mono-num mt-2 flex flex-wrap gap-3 text-[11px] text-[var(--text-muted)]">
                      <span>target: {ov.target_url}</span>
                      <span>project: {ov.project_id}</span>
                      <span>checkpoints: {ov.checkpoint_seq}</span>
                      <span>recoveries: {ov.recovery_count}</span>
                    </div>
                  </div>
                  <div className="flex flex-wrap gap-2">
                    {['READY', 'PAUSED', 'INTERRUPTED', 'WAITING_APPROVAL'].includes(ov.status) ? (
                      <button
                        type="button"
                        disabled={busy}
                        onClick={handleRunMission}
                        className="inline-flex items-center gap-1.5 rounded-lg border border-[rgba(16,185,129,0.4)] bg-[var(--accent-emerald-soft)] px-3 py-1.5 text-xs font-medium text-[var(--accent-emerald)] hover:brightness-110"
                      >
                        <Play className="h-3.5 w-3.5" />
                        Run / Resume
                      </button>
                    ) : null}
                    {ov.status === 'RUNNING' ? (
                      <button
                        type="button"
                        onClick={() => void handleTransition('PAUSED')}
                        className="inline-flex items-center gap-1.5 rounded-lg border border-[rgba(245,158,11,0.4)] bg-[var(--accent-amber-soft)] px-3 py-1.5 text-xs text-[var(--accent-amber)]"
                      >
                        <Pause className="h-3.5 w-3.5" />
                        Pause
                      </button>
                    ) : null}
                    {!['COMPLETED', 'FAILED', 'CANCELLED'].includes(ov.status) ? (
                      <button
                        type="button"
                        onClick={() => void handleTransition('CANCELLED')}
                        className="inline-flex items-center gap-1.5 rounded-lg border border-[rgba(244,63,94,0.4)] bg-[var(--accent-crimson-soft)] px-3 py-1.5 text-xs text-[var(--accent-crimson)]"
                      >
                        <Square className="h-3.5 w-3.5" />
                        Cancel
                      </button>
                    ) : null}
                  </div>
                </div>

                <div className="mt-5 grid grid-cols-1 gap-4 border-t border-[var(--border-subtle)] pt-4 md:grid-cols-3">
                  <BudgetArc used={ov.requests_used ?? 0} max={ov.max_request_budget} label="Request Budget" />
                  <div className="md:col-span-2">
                    <CoverageHonestyBar
                      tested={detail.coverage_honesty.tested_families}
                      untested={detail.coverage_honesty.untested_families}
                    />
                  </div>
                </div>
              </TelemetryCard>

              {/* Interactive DAG Canvas */}
              <TelemetryCard>
                <div className="mb-3 flex items-center justify-between">
                  <div>
                    <h3 className="font-display text-sm font-semibold text-[var(--text-primary)]">Task Dependency DAG</h3>
                    <p className="text-[11px] text-[var(--text-muted)]">
                      Click any node to inspect fencing state, dependencies, and tool errors. Animated conduits run only while leased/running.
                    </p>
                  </div>
                  <div className="font-mono-num text-[11px] text-[var(--text-secondary)]">
                    {ov.tasks_completed ?? 0}/{ov.tasks_total ?? 0} completed
                  </div>
                </div>
                <MissionDagCanvas
                  tasks={detail.task_dag}
                  selectedTaskId={inspectedTask?.task_id}
                  onSelectTask={(t) => setInspectedTask(t)}
                />
              </TelemetryCard>

              {/* Human Approval Queue */}
              {detail.waiting_approvals.length > 0 ? (
                <TelemetryCard className="border-[rgba(245,158,11,0.4)]">
                  <div className="mb-3 flex items-center gap-2 text-sm font-semibold text-[var(--accent-amber)]">
                    <ShieldAlert className="h-4 w-4" />
                    Human Approval Queue ({detail.waiting_approvals.length})
                  </div>
                  <div className="space-y-2">
                    {detail.waiting_approvals.map((w) => (
                      <div key={w.task_id} className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-[rgba(245,158,11,0.3)] bg-[var(--accent-amber-soft)]/50 px-3 py-2.5">
                        <div>
                          <div className="font-mono-num text-xs font-semibold text-[var(--text-primary)]">
                            {w.capability} <span className="text-[var(--text-muted)]">({w.task_id})</span>
                          </div>
                          <div className="text-[11px] text-[var(--text-secondary)]">{w.reason}</div>
                        </div>
                        <button
                          type="button"
                          onClick={() => void handleApprove(w.task_id)}
                          className="inline-flex items-center gap-1.5 rounded-lg border border-[rgba(16,185,129,0.4)] bg-[var(--accent-emerald-soft)] px-3 py-1.5 text-xs font-medium text-[var(--accent-emerald)]"
                        >
                          <CheckCircle2 className="h-3.5 w-3.5" />
                          Approve Task
                        </button>
                      </div>
                    ))}
                  </div>
                </TelemetryCard>
              ) : null}

              {/* Checkpoints & Events */}
              <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
                <TelemetryCard>
                  <h3 className="font-display mb-2.5 text-sm font-semibold text-[var(--text-primary)]">
                    Append-Only Event Log ({detail.events.length})
                  </h3>
                  <div className="max-h-60 space-y-1.5 overflow-y-auto pr-1">
                    {detail.events.slice().reverse().map((e) => (
                      <div key={e.event_id} className="rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-canvas)]/60 px-2.5 py-2 text-[11px]">
                        <div className="flex items-center justify-between gap-2">
                          <span className="font-mono-num font-medium text-[var(--accent-cyan)]">{e.event_type}</span>
                          <span className="font-mono-num text-[9.5px] text-[var(--text-muted)]">{e.actor}</span>
                        </div>
                        <div className="mt-0.5 text-[var(--text-secondary)]">{e.summary}</div>
                      </div>
                    ))}
                  </div>
                </TelemetryCard>

                <TelemetryCard>
                  <h3 className="font-display mb-2.5 text-sm font-semibold text-[var(--text-primary)]">
                    Recovery Checkpoints ({detail.checkpoints.length})
                  </h3>
                  {detail.checkpoints.length ? (
                    <div className="max-h-60 space-y-1.5 overflow-y-auto pr-1">
                      {detail.checkpoints.map((c) => (
                        <div key={c.checkpoint_seq} className="rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-canvas)]/60 px-2.5 py-2 text-[11px]">
                          <div className="flex items-center justify-between">
                            <span className="font-mono-num font-semibold text-[var(--text-primary)]">ckpt #{c.checkpoint_seq}</span>
                            <span className="font-mono-num text-[9.5px] text-[var(--text-muted)]">{c.created_at.slice(11, 19)}Z</span>
                          </div>
                          <div className="mt-0.5 text-[var(--text-secondary)]">{c.reason}</div>
                        </div>
                      ))}
                    </div>
                  ) : (
                    <div className="py-8 text-center text-xs text-[var(--text-muted)]">Checkpoints appear after mission cycles run.</div>
                  )}
                </TelemetryCard>
              </div>
            </>
          ) : (
            <EmptyState
              title="Select or create a mission"
              description="Autonomous missions persist their task DAG, budget, and crash-recovery checkpoints in SQLite."
              icon={ShieldCheck}
            />
          )}
        </div>
      </div>

      <InspectorDrawer
        open={Boolean(inspectedTask)}
        title={inspectedTask?.title ?? ''}
        subtitle={inspectedTask?.task_id}
        onClose={() => setInspectedTask(null)}
      >
        {inspectedTask ? (
          <div className="space-y-4 text-xs">
            <div className="flex flex-wrap gap-2">
              <StatusPill label={inspectedTask.state} />
              <span className="font-mono-num rounded border border-[var(--border-strong)] bg-[var(--bg-elevated)] px-2 py-0.5 text-[10.5px] text-[var(--text-primary)]">
                {inspectedTask.capability}
              </span>
            </div>
            <div className="grid grid-cols-2 gap-3 rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-canvas)]/60 p-3">
              <div>
                <div className="text-[10px] uppercase text-[var(--text-muted)]">Worker Role</div>
                <div className="font-mono-num mt-0.5 text-[var(--text-primary)]">{inspectedTask.worker_role}</div>
              </div>
              <div>
                <div className="text-[10px] uppercase text-[var(--text-muted)]">Priority / Requests</div>
                <div className="font-mono-num mt-0.5 text-[var(--text-primary)]">
                  P{inspectedTask.priority} · {inspectedTask.requests_spent} req
                </div>
              </div>
            </div>
            <div>
              <div className="mb-1 text-[10px] uppercase text-[var(--text-muted)]">Dependencies</div>
              {inspectedTask.depends_on.length ? (
                <div className="flex flex-wrap gap-1.5">
                  {inspectedTask.depends_on.map((d) => (
                    <span key={d} className="font-mono-num rounded border border-[var(--border-subtle)] bg-[var(--bg-elevated)] px-2 py-0.5 text-[11px]">
                      {d}
                    </span>
                  ))}
                </div>
              ) : (
                <span className="text-[var(--text-secondary)]">Root task (no prerequisites)</span>
              )}
            </div>
            {inspectedTask.last_error ? (
              <div className="rounded-lg border border-[rgba(244,63,94,0.35)] bg-[var(--accent-crimson-soft)] p-3 text-[var(--text-primary)]">
                <div className="mb-1 text-[10px] font-semibold uppercase text-[var(--accent-crimson)]">Last Status Note</div>
                {inspectedTask.last_error}
              </div>
            ) : null}
          </div>
        ) : null}
      </InspectorDrawer>
    </div>
  );
}
