import React, { useCallback, useEffect, useState } from 'react';
import { BrainCircuit, Lock, Play, Plus, ShieldCheck } from 'lucide-react';
import { api, ApiError } from '../lib/api';
import type { AIOverviewResponse } from '../lib/types';
import {
  ErrorBanner,
  NoticeBanner,
  SectionHeader,
  StatusPill,
  TelemetryCard,
} from '../components/ui/Primitives';

export function AIOrchestrationPage() {
  const [data, setData] = useState<AIOverviewResponse | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [busyId, setBusyId] = useState<string | null>(null);

  const [presetId, setPresetId] = useState('ollama');
  const [modelId, setModelId] = useState('local-ollama-1');
  const [modelIdentifier, setModelIdentifier] = useState('llama3.2');
  const [endpoint, setEndpoint] = useState('http://127.0.0.1:11434');
  const [apiKey, setApiKey] = useState('');

  const load = useCallback(async () => {
    try {
      const res = await api.aiOverview();
      setData(res);
    } catch (e) {
      setError(e instanceof ApiError ? e.message : 'Unable to load AI orchestration state.');
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load]);

  const handleRegister = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusyId('register');
    setError(null);
    setNotice(null);
    try {
      await api.registerProvider({
        model_id: modelId.trim(),
        preset_id: presetId || null,
        endpoint: endpoint.trim() || undefined,
        model_identifier: modelIdentifier.trim(),
        api_key: apiKey || null,
      });
      setApiKey(''); // Immediately wipe from memory; never persisted in browser storage.
      setNotice(`Registered "${modelId}" in encrypted backend store. Connection test is required before enabling.`);
      await load();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Failed to register provider.');
    } finally {
      setBusyId(null);
    }
  };

  const handleTest = async (id: string) => {
    setBusyId(id);
    setError(null);
    setNotice(null);
    try {
      const res = await api.testProvider(id);
      if (res.ok) {
        setNotice(`Connection test passed for ${id}.`);
      } else {
        setError(`Connection test failed for ${id}: ${res.message}`);
      }
      await load();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Connection test failed.');
    } finally {
      setBusyId(null);
    }
  };

  const handleToggle = async (id: string, enabled: boolean) => {
    setBusyId(id);
    setError(null);
    try {
      await api.toggleProvider(id, enabled, false);
      setNotice(`Provider ${id} ${enabled ? 'enabled' : 'disabled'}.`);
      await load();
    } catch (err) {
      setError(err instanceof ApiError ? err.message : 'Toggle rejected.');
    } finally {
      setBusyId(null);
    }
  };

  return (
    <div>
      <SectionHeader
        eyebrow="Phases 8 & 24 · Multi-Model Orchestration"
        title="AI Intelligence & Model Orchestration"
        description="Provider-agnostic routing across 7 specialist agent roles with an independent Critic model. Credentials stay encrypted on the backend and are never echoed to the browser."
      />

      <NoticeBanner tone="violet">
        <strong>Non-authoritative invariant enforced:</strong>{' '}
        <code className="font-mono-num">authoritative_security_decision = false</code> is hardcoded in the orchestrator. Models may propose hypotheses and critique evidence — only deterministic verifiers confirm findings.
      </NoticeBanner>

      {error ? <ErrorBanner message={error} onDismiss={() => setError(null)} /> : null}
      {notice ? <NoticeBanner tone="emerald">{notice}</NoticeBanner> : null}

      {/* Frontier Readiness Slots */}
      <TelemetryCard className="mb-4">
        <div className="mb-3 flex items-center justify-between">
          <h2 className="font-display text-sm font-semibold text-[var(--text-primary)]">
            Frontier Model Readiness Registry ({data?.readiness_slots.length ?? 0} slots)
          </h2>
          <span className="font-mono-num text-[10px] text-[var(--text-muted)]">Honest status · zero unconfigured probing</span>
        </div>
        <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2 lg:grid-cols-5">
          {(data?.readiness_slots || []).map((slot) => (
            <div
              key={slot.slot_id}
              className="rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-elevated)]/50 p-3 text-xs"
            >
              <div className="flex items-start justify-between gap-2">
                <div className="font-semibold text-[var(--text-primary)]">{slot.provider}</div>
                {slot.state === 'ACCESS_RESTRICTED_UNAVAILABLE' ? (
                  <Lock className="h-3.5 w-3.5 shrink-0 text-[var(--text-muted)]" />
                ) : slot.state === 'CONFIGURED_AND_TESTED' ? (
                  <ShieldCheck className="h-3.5 w-3.5 shrink-0 text-[var(--accent-emerald)]" />
                ) : null}
              </div>
              <div className="mt-0.5 text-[10.5px] text-[var(--text-muted)]">{slot.model_family}</div>
              <div className="mt-2">
                <StatusPill
                  label={
                    slot.state === 'ACCESS_RESTRICTED_UNAVAILABLE'
                      ? 'RESTRICTED'
                      : slot.state === 'CONFIGURED_AND_TESTED'
                        ? 'READY'
                        : 'UNCONFIGURED'
                  }
                  tone={
                    slot.state === 'CONFIGURED_AND_TESTED'
                      ? 'emerald'
                      : slot.state === 'ACCESS_RESTRICTED_UNAVAILABLE'
                        ? 'slate'
                        : 'amber'
                  }
                />
              </div>
              <div className="mt-1.5 text-[10px] text-[var(--text-muted)]">{slot.notes}</div>
            </div>
          ))}
        </div>
      </TelemetryCard>

      {/* Specialist Roles & Provider Management */}
      <div className="grid grid-cols-1 gap-4 xl:grid-cols-12">
        <TelemetryCard className="xl:col-span-7">
          <div className="mb-3 flex items-center gap-2 text-sm font-semibold text-[var(--text-primary)]">
            <BrainCircuit className="h-4 w-4 text-[var(--accent-violet)]" />
            7 Specialist Agent Roles (Proposer → Distinct Critic → Policy Gate)
          </div>
          <div className="grid grid-cols-1 gap-2.5 md:grid-cols-2">
            {(data?.specialist_roles || []).map((r) => (
              <div key={r.role} className="rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-canvas)]/60 p-3 text-xs">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-mono-num text-[11px] font-semibold text-[var(--accent-violet)]">{r.role}</span>
                  <span className="font-mono-num rounded border border-[var(--border-subtle)] px-1.5 py-0.5 text-[9px] text-[var(--text-muted)]">
                    ADVISORY
                  </span>
                </div>
                <p className="mt-1 text-[11px] text-[var(--text-secondary)]">{r.purpose}</p>
                <div className="font-mono-num mt-2 text-[9.5px] text-[var(--text-muted)]">
                  schema: {r.schema} ({r.fields.length} strict fields)
                </div>
              </div>
            ))}
          </div>
        </TelemetryCard>

        <div className="space-y-4 xl:col-span-5">
          <TelemetryCard glow>
            <form onSubmit={handleRegister} className="space-y-3">
              <div className="flex items-center gap-2 text-sm font-semibold text-[var(--text-primary)]">
                <Plus className="h-4 w-4 text-[var(--accent-cyan)]" />
                Register Provider Profile
              </div>
              <div className="grid grid-cols-2 gap-2">
                <label className="block text-xs">
                  <span className="mb-1 block text-[var(--text-secondary)]">Preset</span>
                  <select
                    value={presetId}
                    onChange={(e) => {
                      const pid = e.target.value;
                      setPresetId(pid);
                      const pr = data?.presets.find((p) => p.preset_id === pid);
                      if (pr) setEndpoint(pr.default_endpoint);
                    }}
                    className="w-full rounded-lg border border-[var(--border-strong)] bg-[var(--bg-canvas)] px-2.5 py-1.5 text-xs text-[var(--text-primary)]"
                  >
                    {(data?.presets || []).map((p) => (
                      <option key={p.preset_id} value={p.preset_id}>{p.provider_name}</option>
                    ))}
                  </select>
                </label>
                <label className="block text-xs">
                  <span className="mb-1 block text-[var(--text-secondary)]">Model ID</span>
                  <input
                    value={modelId}
                    onChange={(e) => setModelId(e.target.value)}
                    required
                    className="font-mono-num w-full rounded-lg border border-[var(--border-strong)] bg-[var(--bg-canvas)] px-2.5 py-1.5 text-xs text-[var(--text-primary)]"
                  />
                </label>
              </div>
              <label className="block text-xs">
                <span className="mb-1 block text-[var(--text-secondary)]">Model Identifier</span>
                <input
                  value={modelIdentifier}
                  onChange={(e) => setModelIdentifier(e.target.value)}
                  required
                  className="font-mono-num w-full rounded-lg border border-[var(--border-strong)] bg-[var(--bg-canvas)] px-2.5 py-1.5 text-xs text-[var(--text-primary)]"
                />
              </label>
              <label className="block text-xs">
                <span className="mb-1 block text-[var(--text-secondary)]">Endpoint URL</span>
                <input
                  value={endpoint}
                  onChange={(e) => setEndpoint(e.target.value)}
                  required
                  className="font-mono-num w-full rounded-lg border border-[var(--border-strong)] bg-[var(--bg-canvas)] px-2.5 py-1.5 text-xs text-[var(--text-primary)]"
                />
              </label>
              <label className="block text-xs">
                <span className="mb-1 block text-[var(--text-secondary)]">API Key (optional · stored encrypted server-side, never in browser)</span>
                <input
                  type="password"
                  autoComplete="off"
                  value={apiKey}
                  onChange={(e) => setApiKey(e.target.value)}
                  placeholder="Sent once to backend EncryptedSecretStore"
                  className="font-mono-num w-full rounded-lg border border-[var(--border-strong)] bg-[var(--bg-canvas)] px-2.5 py-1.5 text-xs text-[var(--text-primary)]"
                />
              </label>
              <button
                type="submit"
                disabled={busyId === 'register'}
                className="w-full rounded-lg border border-[var(--border-accent)] bg-[var(--accent-cyan-soft)] px-4 py-2 text-xs font-semibold text-[var(--accent-cyan)] hover:brightness-110 disabled:opacity-50"
              >
                Save Provider (Untested Gate)
              </button>
            </form>
          </TelemetryCard>

          <TelemetryCard>
            <h3 className="font-display mb-2.5 text-sm font-semibold text-[var(--text-primary)]">
              Registered Providers ({data?.providers.length ?? 0})
            </h3>
            {data?.providers.length ? (
              <div className="space-y-2">
                {data.providers.map((p) => (
                  <div key={p.model_id} className="rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-elevated)]/60 p-3 text-xs">
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono-num font-semibold text-[var(--text-primary)]">{p.model_id}</span>
                      <StatusPill
                        label={p.connection_tested ? (p.enabled ? 'ENABLED' : 'TESTED') : 'UNTESTED'}
                        tone={p.connection_tested && p.enabled ? 'emerald' : 'amber'}
                      />
                    </div>
                    <div className="font-mono-num mt-1 text-[10.5px] text-[var(--text-muted)]">
                      {p.provider_name} · {p.model_identifier} · key={p.has_secret ? 'STORED' : 'NONE'}
                    </div>
                    {p.last_test_error ? (
                      <div className="mt-1 text-[10.5px] text-[var(--accent-crimson)]">{p.last_test_error}</div>
                    ) : null}
                    <div className="mt-2 flex gap-2">
                      <button
                        type="button"
                        disabled={busyId === p.model_id}
                        onClick={() => void handleTest(p.model_id)}
                        className="inline-flex items-center gap-1 rounded border border-[var(--border-strong)] bg-[var(--bg-surface)] px-2.5 py-1 text-[11px] hover:bg-[var(--bg-hover)]"
                      >
                        <Play className="h-3 w-3" />
                        Test Connection
                      </button>
                      <button
                        type="button"
                        disabled={busyId === p.model_id}
                        onClick={() => void handleToggle(p.model_id, !p.enabled)}
                        className="rounded border border-[var(--border-strong)] bg-[var(--bg-surface)] px-2.5 py-1 text-[11px] hover:bg-[var(--bg-hover)]"
                      >
                        {p.enabled ? 'Disable' : 'Enable'}
                      </button>
                    </div>
                  </div>
                ))}
              </div>
            ) : (
              <p className="py-4 text-center text-xs text-[var(--text-muted)]">No providers registered in this DB yet.</p>
            )}
          </TelemetryCard>
        </div>
      </div>
    </div>
  );
}
