import React, { useEffect, useState } from 'react';
import { CheckCircle2, KeyRound, ShieldAlert } from 'lucide-react';
import { api, ApiError } from '../lib/api';
import {
  ErrorBanner,
  NoticeBanner,
  OriginBadge,
  SectionHeader,
  StatusPill,
  TelemetryCard,
} from '../components/ui/Primitives';

export function AuthzMatrixPage() {
  const [data, setData] = useState<{
    identities: Array<{ identity_id: string; role_kind: string; role_name: string; is_privileged: boolean }>;
    policy_kinds: string[];
    classifications: string[];
    artifact_origin: string;
    artifact_records: unknown;
    sample_spec: Record<string, unknown>;
  } | null>(null);
  const [specText, setSpecText] = useState('');
  const [validation, setValidation] = useState<{
    valid: boolean;
    errors?: string[];
    has_complete_contract: boolean;
    predicted_outcome_behavior: string;
    note?: string;
  } | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    api
      .authzOverview()
      .then((res) => {
        setData(res);
        setSpecText(JSON.stringify(res.sample_spec, null, 2));
      })
      .catch((e) => setError(e instanceof ApiError ? e.message : 'Unable to load authorization intelligence.'));
  }, []);

  const handleValidate = async () => {
    setError(null);
    try {
      const parsed = JSON.parse(specText) as Record<string, unknown>;
      const res = await api.validateAuthzSpec(parsed);
      setValidation(res);
    } catch (e) {
      setError(e instanceof SyntaxError ? 'Invalid JSON specification.' : e instanceof ApiError ? e.message : 'Validation failed.');
    }
  };

  const bolaList = Array.isArray(data?.artifact_records) ? data.artifact_records : [];

  return (
    <div>
      <SectionHeader
        eyebrow="Phase 23 · DeclarativeAuthzSpec"
        title="Multi-Identity Authorization"
        description="Object-level ownership and role-boundary intelligence. HTTP status codes alone never confirm BOLA or BFLA."
      />

      {error ? <ErrorBanner message={error} onDismiss={() => setError(null)} /> : null}

      <div className="grid grid-cols-1 gap-4 xl:grid-cols-12">
        {/* Identity Catalog */}
        <TelemetryCard className="xl:col-span-5">
          <div className="mb-3 flex items-center gap-2 text-sm font-semibold text-[var(--text-primary)]">
            <KeyRound className="h-4 w-4 text-[var(--accent-cyan)]" />
            Identity Catalog & Role Matrix
          </div>
          <div className="space-y-2">
            {(data?.identities || []).map((id) => (
              <div
                key={id.identity_id}
                className="flex items-center justify-between rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-elevated)]/50 px-3 py-2 text-xs"
              >
                <div>
                  <div className="font-mono-num font-semibold text-[var(--text-primary)]">{id.identity_id}</div>
                  <div className="text-[10.5px] text-[var(--text-muted)]">{id.role_kind} · role={id.role_name}</div>
                </div>
                <StatusPill label={id.is_privileged ? 'PRIVILEGED' : 'STANDARD'} tone={id.is_privileged ? 'amber' : 'cyan'} />
              </div>
            ))}
          </div>

          <div className="mt-4 border-t border-[var(--border-subtle)] pt-3">
            <div className="font-mono-num mb-2 text-[10px] uppercase tracking-wider text-[var(--text-muted)]">
              Classification Taxonomy
            </div>
            <div className="flex flex-wrap gap-1.5">
              {(data?.classifications || []).map((c) => (
                <StatusPill key={c} label={c} />
              ))}
            </div>
          </div>
        </TelemetryCard>

        {/* Declarative Spec Validator */}
        <TelemetryCard className="xl:col-span-7" glow>
          <div className="mb-2 flex items-center justify-between">
            <h2 className="font-display text-sm font-semibold text-[var(--text-primary)]">
              DeclarativeAuthzSpec Validator (<code className="font-mono-num text-[11px]">extra=&quot;forbid&quot;</code>)
            </h2>
            <button
              type="button"
              onClick={handleValidate}
              className="rounded-lg border border-[var(--border-accent)] bg-[var(--accent-cyan-soft)] px-3 py-1.5 text-xs font-semibold text-[var(--accent-cyan)] hover:brightness-110"
            >
              Validate Contract
            </button>
          </div>
          <p className="mb-3 text-[11px] text-[var(--text-secondary)]">
            Try switching <code className="font-mono-num">policy_kind</code> to <code className="font-mono-num">&quot;UNKNOWN_POLICY&quot;</code> or clearing <code className="font-mono-num">evidence_rules</code> to observe fail-closed <code className="font-mono-num">INCONCLUSIVE</code> behavior.
          </p>
          <textarea
            rows={13}
            value={specText}
            onChange={(e) => setSpecText(e.target.value)}
            className="font-mono-num w-full rounded-lg border border-[var(--border-strong)] bg-[var(--bg-canvas)] p-3 text-[11px] text-[var(--text-primary)]"
          />
          {validation ? (
            <div className="mt-3">
              {validation.valid ? (
                <NoticeBanner tone={validation.has_complete_contract ? 'emerald' : 'amber'}>
                  <div className="flex items-center gap-1.5 font-semibold">
                    {validation.has_complete_contract ? <CheckCircle2 className="h-4 w-4" /> : <ShieldAlert className="h-4 w-4" />}
                    {validation.predicted_outcome_behavior}
                  </div>
                  <div className="mt-1">{validation.note}</div>
                </NoticeBanner>
              ) : (
                <ErrorBanner message={`Schema rejected: ${(validation.errors || []).join(' | ')}`} />
              )}
            </div>
          ) : null}
        </TelemetryCard>
      </div>

      {/* Historical Phase 18 crAPI BOLA Evidence */}
      <TelemetryCard className="mt-4">
        <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="font-display text-sm font-semibold text-[var(--text-primary)]">
              Phase 18 crAPI Multi-Account Evidence
            </h2>
            <p className="text-[11px] text-[var(--text-muted)]">
              Recorded cross-user comparison artifacts from the isolated local Docker lab.
            </p>
          </div>
          <OriginBadge origin={data?.artifact_origin} />
        </div>
        {bolaList.length ? (
          <pre className="font-mono-num max-h-64 overflow-auto rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-canvas)] p-3 text-[10.5px] text-[var(--text-secondary)]">
            {JSON.stringify(bolaList, null, 2)}
          </pre>
        ) : (
          <div className="rounded-lg border border-dashed border-[var(--border-subtle)] p-4 text-xs text-[var(--text-muted)]">
            {data?.artifact_records && typeof data.artifact_records === 'object' ? (
              <pre className="font-mono-num max-h-64 overflow-auto text-[10.5px] text-[var(--text-secondary)]">
                {JSON.stringify(data.artifact_records, null, 2)}
              </pre>
            ) : (
              'No Phase 18 crAPI BOLA artifact file detected in artifacts/phase18/bola-results.json.'
            )}
          </div>
        )}
      </TelemetryCard>
    </div>
  );
}
