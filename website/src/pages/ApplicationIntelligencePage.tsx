import React, { useCallback, useEffect, useState } from 'react';
import { Network, ShieldAlert, Upload } from 'lucide-react';
import { api, ApiError } from '../lib/api';
import type { AppGraphNodeItem, AppGraphResponse } from '../lib/types';
import { AppGraphCanvas } from '../components/visualizations/AppGraphCanvas';
import { InspectorDrawer } from '../components/shell/InspectorDrawer';
import {
  EmptyState,
  ErrorBanner,
  NoticeBanner,
  SectionHeader,
  StatusPill,
  TelemetryCard,
} from '../components/ui/Primitives';

const SAMPLE_HAR = JSON.stringify(
  {
    log: {
      version: '1.2',
      entries: [
        {
          request: {
            method: 'GET',
            url: 'http://127.0.0.1:13000/portal?tab=orders',
            headers: [{ name: 'Authorization', value: 'Bearer SAMPLE_REDACTED_TOKEN' }],
          },
          response: {
            status: 200,
            headers: [{ name: 'Content-Type', value: 'text/html' }],
            content: { text: '<html><body>Portal</body></html>' },
          },
        },
        {
          _initiator: { url: 'http://127.0.0.1:13000/portal' },
          request: {
            method: 'GET',
            url: 'http://127.0.0.1:13000/api/orders/101?search=demo',
            headers: [{ name: 'Cookie', value: 'session=SHOULD_BE_REDACTED' }],
          },
          response: {
            status: 200,
            headers: [{ name: 'Content-Type', value: 'application/json' }],
            content: { text: '{"id":101}' },
          },
        },
        {
          _initiator: { url: 'http://127.0.0.1:13000/portal' },
          request: {
            method: 'GET',
            url: 'http://127.0.0.1:13000/api/orders/202',
            headers: [{ name: 'Cookie', value: 'session=SHOULD_BE_REDACTED' }],
          },
          response: {
            status: 200,
            headers: [{ name: 'Content-Type', value: 'application/json' }],
            content: { text: '{"id":202}' },
          },
        },
      ],
    },
  },
  null,
  2,
);

export function ApplicationIntelligencePage({ refreshTick }: { refreshTick: number }) {
  const [graphs, setGraphs] = useState<Array<{ graph_id: string; node_count: number }>>([]);
  const [activeGraph, setActiveGraph] = useState<AppGraphResponse | null>(null);
  const [graphIdInput, setGraphIdInput] = useState('portal-har-sample');
  const [identityId, setIdentityId] = useState('user_a');
  const [role, setRole] = useState('member');
  const [harText, setHarText] = useState(SAMPLE_HAR);
  const [selectedNode, setSelectedNode] = useState<AppGraphNodeItem | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const loadGraphs = useCallback(async () => {
    try {
      const res = await api.appGraphs();
      setGraphs(res.graphs);
      if (!activeGraph && res.graphs.length) {
        const loaded = await api.appGraph(res.graphs[0].graph_id);
        setActiveGraph(loaded);
      }
    } catch (e) {
      setError(e instanceof ApiError ? e.message : 'Unable to load application graphs.');
    }
  }, [activeGraph]);

  useEffect(() => {
    void loadGraphs();
  }, [loadGraphs, refreshTick]);

  const handleIngest = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    setNotice(null);
    try {
      const parsed = JSON.parse(harText) as Record<string, unknown>;
      const res = await api.ingestHar({
        graph_id: graphIdInput.trim(),
        har_data: parsed,
        identity_id: identityId.trim() || 'anonymous',
        role: role.trim() || 'anonymous',
        scope: { scope_file: 'lab/lab-scope.json', allow_private_ips: true },
      });
      setActiveGraph(res);
      setNotice(
        `Passively ingested ${res.ingested_observations ?? 0} observation(s) into "${res.graph_id}". Credentials, cookies, and query values were scrubbed before persistence.`,
      );
      await loadGraphs();
    } catch (err) {
      setError(err instanceof SyntaxError ? 'Invalid JSON in HAR payload.' : err instanceof ApiError ? err.message : 'HAR ingestion failed.');
    } finally {
      setBusy(false);
    }
  };

  return (
    <div>
      <SectionHeader
        eyebrow="Phase 22 · ApplicationStateGraph"
        title="Application Intelligence"
        description="Zero-network passive HAR 1.2 ingestion with pre-persistence secret redaction, {id} operation grouping, and visibility classification."
      />

      <NoticeBanner tone="amber">
        <strong>Passive observation boundary:</strong> Discovered routes, parameters, and role-specific APIs never prove vulnerability existence. They generate exploration task drafts for authorized verification only.
      </NoticeBanner>

      {error ? <ErrorBanner message={error} onDismiss={() => setError(null)} /> : null}
      {notice ? <NoticeBanner tone="emerald">{notice}</NoticeBanner> : null}

      <div className="grid grid-cols-1 gap-4 xl:grid-cols-12">
        <TelemetryCard className="xl:col-span-4">
          <form onSubmit={handleIngest} className="space-y-3">
            <div className="flex items-center gap-2 text-sm font-semibold text-[var(--text-primary)]">
              <Upload className="h-4 w-4 text-[var(--accent-cyan)]" />
              Passive HAR 1.2 Ingestion
            </div>
            <label className="block text-xs">
              <span className="mb-1 block text-[var(--text-secondary)]">Graph ID</span>
              <input
                value={graphIdInput}
                onChange={(e) => setGraphIdInput(e.target.value)}
                required
                className="font-mono-num w-full rounded-lg border border-[var(--border-strong)] bg-[var(--bg-canvas)] px-3 py-1.5 text-xs text-[var(--text-primary)]"
              />
            </label>
            <div className="grid grid-cols-2 gap-2">
              <label className="block text-xs">
                <span className="mb-1 block text-[var(--text-secondary)]">Identity ID</span>
                <input
                  value={identityId}
                  onChange={(e) => setIdentityId(e.target.value)}
                  className="font-mono-num w-full rounded-lg border border-[var(--border-strong)] bg-[var(--bg-canvas)] px-2.5 py-1.5 text-xs text-[var(--text-primary)]"
                />
              </label>
              <label className="block text-xs">
                <span className="mb-1 block text-[var(--text-secondary)]">Role</span>
                <input
                  value={role}
                  onChange={(e) => setRole(e.target.value)}
                  className="font-mono-num w-full rounded-lg border border-[var(--border-strong)] bg-[var(--bg-canvas)] px-2.5 py-1.5 text-xs text-[var(--text-primary)]"
                />
              </label>
            </div>
            <label className="block text-xs">
              <span className="mb-1 block text-[var(--text-secondary)]">HAR JSON Payload (local sample pre-filled)</span>
              <textarea
                rows={10}
                value={harText}
                onChange={(e) => setHarText(e.target.value)}
                className="font-mono-num w-full rounded-lg border border-[var(--border-strong)] bg-[var(--bg-canvas)] p-2.5 text-[10.5px] text-[var(--text-primary)]"
              />
            </label>
            <button
              type="submit"
              disabled={busy}
              className="w-full rounded-lg border border-[var(--border-accent)] bg-[var(--accent-cyan-soft)] px-4 py-2 text-xs font-semibold text-[var(--accent-cyan)] hover:brightness-110 disabled:opacity-50"
            >
              {busy ? 'Redacting & Building Graph…' : 'Ingest & Build State Graph'}
            </button>
          </form>

          {graphs.length ? (
            <div className="mt-5 border-t border-[var(--border-subtle)] pt-3">
              <div className="font-mono-num mb-2 text-[10px] uppercase tracking-wider text-[var(--text-muted)]">
                Saved Graphs
              </div>
              <div className="space-y-1.5">
                {graphs.map((g) => (
                  <button
                    key={g.graph_id}
                    type="button"
                    onClick={async () => {
                      const d = await api.appGraph(g.graph_id);
                      setActiveGraph(d);
                    }}
                    className={`flex w-full items-center justify-between rounded-lg border px-2.5 py-1.5 text-xs ${
                      activeGraph?.graph_id === g.graph_id
                        ? 'border-[var(--border-accent)] bg-[var(--accent-cyan-soft)]/50 text-[var(--text-primary)]'
                        : 'border-[var(--border-subtle)] text-[var(--text-secondary)] hover:bg-[var(--bg-hover)]'
                    }`}
                  >
                    <span className="font-mono-num truncate">{g.graph_id}</span>
                    <span className="font-mono-num text-[10px] text-[var(--text-muted)]">{g.node_count} nodes</span>
                  </button>
                ))}
              </div>
            </div>
          ) : null}
        </TelemetryCard>

        <div className="space-y-4 xl:col-span-8">
          {activeGraph ? (
            <>
              <TelemetryCard>
                <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
                  <div>
                    <h2 className="font-display text-base font-semibold text-[var(--text-primary)]">
                      Graph: <span className="font-mono-num">{activeGraph.graph_id}</span>
                    </h2>
                    <div className="font-mono-num text-[11px] text-[var(--text-muted)]">
                      {activeGraph.summary.node_count} nodes · {activeGraph.summary.edge_count} edges
                    </div>
                  </div>
                  <div className="flex flex-wrap gap-1.5 text-[10px]">
                    <span className="rounded border border-[rgba(16,185,129,0.4)] px-1.5 py-0.5 text-[var(--accent-emerald)]">PUBLIC</span>
                    <span className="rounded border border-[rgba(34,211,238,0.4)] px-1.5 py-0.5 text-[var(--accent-cyan)]">AUTH</span>
                    <span className="rounded border border-[rgba(245,158,11,0.4)] px-1.5 py-0.5 text-[var(--accent-amber)]">ROLE</span>
                    <span className="rounded border border-[rgba(167,139,250,0.4)] px-1.5 py-0.5 text-[var(--accent-violet)]">SESSION</span>
                  </div>
                </div>
                <AppGraphCanvas nodes={activeGraph.nodes} edges={activeGraph.edges} onSelectNode={setSelectedNode} />
              </TelemetryCard>

              <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
                <TelemetryCard>
                  <h3 className="font-display mb-2 text-sm font-semibold text-[var(--text-primary)]">
                    Discovery Intelligence Signals
                  </h3>
                  <div className="space-y-2 text-xs">
                    <div>
                      <span className="text-[var(--text-muted)]">Parameterized API groups: </span>
                      <span className="font-mono-num text-[var(--text-primary)]">
                        {activeGraph.analysis.parameterized_apis.length}
                      </span>
                    </div>
                    <div>
                      <span className="text-[var(--text-muted)]">Role-specific APIs: </span>
                      <span className="font-mono-num text-[var(--accent-amber)]">
                        {activeGraph.analysis.role_specific_apis.length}
                      </span>
                    </div>
                    <div>
                      <span className="text-[var(--text-muted)]">Orphan routes: </span>
                      <span className="font-mono-num text-[var(--text-primary)]">
                        {activeGraph.analysis.orphan_routes.length}
                      </span>
                    </div>
                    <div>
                      <span className="text-[var(--text-muted)]">SPA fallback shells detected: </span>
                      <span className="font-mono-num text-[var(--text-primary)]">
                        {activeGraph.analysis.spa_shell_routes.length}
                      </span>
                    </div>
                  </div>
                </TelemetryCard>

                <TelemetryCard>
                  <h3 className="font-display mb-2 text-sm font-semibold text-[var(--text-primary)]">
                    Exploration Task Drafts ({activeGraph.analysis.task_drafts.length})
                  </h3>
                  {activeGraph.analysis.task_drafts.length ? (
                    <div className="max-h-48 space-y-1.5 overflow-y-auto">
                      {activeGraph.analysis.task_drafts.map((d, i) => (
                        <div key={i} className="rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-canvas)]/60 px-2.5 py-2 text-[11px]">
                          <div className="flex items-center justify-between gap-2">
                            <span className="font-mono-num text-[var(--accent-cyan)]">{d.capability}</span>
                            <span className="font-mono-num text-[10px] text-[var(--text-muted)]">P{d.priority}</span>
                          </div>
                          <div className="mt-0.5 text-[var(--text-primary)]">{d.title}</div>
                        </div>
                      ))}
                    </div>
                  ) : (
                    <div className="py-4 text-xs text-[var(--text-muted)]">No exploration drafts generated.</div>
                  )}
                </TelemetryCard>
              </div>
            </>
          ) : (
            <EmptyState
              title="No application graph selected"
              description="Submit the pre-filled passive HAR 1.2 payload to demonstrate secret redaction, {id} grouping, and graph exploration drafts."
              icon={Network}
            />
          )}
        </div>
      </div>

      <InspectorDrawer
        open={Boolean(selectedNode)}
        title={selectedNode?.label ?? ''}
        subtitle={selectedNode?.kind}
        onClose={() => setSelectedNode(null)}
      >
        {selectedNode ? (
          <div className="space-y-3 text-xs">
            <div className="flex flex-wrap gap-2">
              <StatusPill label={selectedNode.visibility} />
              <StatusPill label={selectedNode.scope_status} />
            </div>
            <div className="rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-canvas)]/60 p-3 font-mono-num space-y-1">
              <div>origin: {selectedNode.origin || '—'}</div>
              <div>path: {selectedNode.path || '—'}</div>
              <div>method: {selectedNode.method || '—'}</div>
              <div>response_kind: {selectedNode.response_kind || '—'}</div>
              <div>roles: {selectedNode.roles_seen.join(', ') || '—'}</div>
              <div>statuses: {selectedNode.statuses_seen.join(', ') || '—'}</div>
            </div>
            <div className="flex items-center gap-2 text-[11px] text-[var(--accent-amber)]">
              <ShieldAlert className="h-3.5 w-3.5 shrink-0" />
              Passive observation only — not a security finding.
            </div>
          </div>
        ) : null}
      </InspectorDrawer>
    </div>
  );
}
