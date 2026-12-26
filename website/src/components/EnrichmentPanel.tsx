import React, { useEffect, useState } from 'react';
import { api, ApiError } from '../lib/api';
import type { FindingEnrichment, FindingItem } from '../lib/types';
import { NoticeBanner, StatusPill } from './ui/Primitives';

/**
 * Advisory ML/RAG/lookup panel. Deterministic verification remains the
 * authority; everything here is labelled advisory/untrusted.
 */
export function EnrichmentPanel({ finding }: { finding: FindingItem }) {
  const [enrichment, setEnrichment] = useState<FindingEnrichment | null>(
    finding.enrichment && Object.keys(finding.enrichment).length ? finding.enrichment : null,
  );
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    setEnrichment(
      finding.enrichment && Object.keys(finding.enrichment).length ? finding.enrichment : null,
    );
    setError(null);
    const id = finding.id || finding.fingerprint;
    if (!id || (finding.enrichment && Object.keys(finding.enrichment).length)) return;
    let cancelled = false;
    setLoading(true);
    api
      .findingEnrichment(id)
      .then((res) => {
        if (!cancelled) setEnrichment(res.enrichment);
      })
      .catch((e) => {
        if (!cancelled) setError(e instanceof ApiError ? e.message : 'Enrichment unavailable.');
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [finding]);

  if (loading) {
    return <NoticeBanner tone="violet">Loading advisory ML/RAG enrichment…</NoticeBanner>;
  }
  if (error) {
    return <NoticeBanner tone="amber">Enrichment unavailable: {error}</NoticeBanner>;
  }
  if (!enrichment) {
    return (
      <NoticeBanner tone="amber">
        No enrichment recorded for this finding yet. ML/RAG enrichment runs automatically on new scans.
      </NoticeBanner>
    );
  }

  const ml = enrichment.ml;
  const citations = enrichment.rag?.citations || [];
  const lookup = enrichment.lookup?.results || {};

  return (
    <div className="space-y-3">
      <div className="rounded-lg border border-[rgba(167,139,250,0.3)] bg-[var(--accent-violet-soft)] p-3">
        <div className="mb-2 flex flex-wrap items-center gap-2">
          <span className="text-[10px] font-semibold uppercase tracking-wider text-[var(--accent-violet)]">
            ML Triage (Advisory)
          </span>
          <StatusPill label="ADVISORY" tone="violet" />
          {ml?.model_version ? (
            <span className="font-mono-num text-[10px] text-[var(--text-muted)]">{ml.model_version}</span>
          ) : null}
        </div>
        {ml?.enabled && ml.class ? (
          <div className="space-y-1 text-[var(--text-primary)]">
            <div>
              Class: <strong>{ml.class}</strong>
              {ml.confidence != null ? ` · ${(ml.confidence * 100).toFixed(1)}%` : ''}
              {ml.false_positive_risk != null
                ? ` · FP risk ${(ml.false_positive_risk * 100).toFixed(1)}% (experimental)`
                : ''}
            </div>
            {ml.class_suggestions?.length ? (
              <div className="font-mono-num text-[10.5px] text-[var(--text-secondary)]">
                Top classes:{' '}
                {ml.class_suggestions
                  .slice(0, 3)
                  .map((s) => `${s.label} ${(s.probability * 100).toFixed(1)}%`)
                  .join(' · ')}
              </div>
            ) : null}
            {ml.cwe_suggestions?.length ? (
              <div className="font-mono-num text-[10.5px] text-[var(--text-secondary)]">
                CWE suggestions:{' '}
                {ml.cwe_suggestions
                  .slice(0, 3)
                  .map((s) => `${s.cwe} ${(s.probability * 100).toFixed(1)}%`)
                  .join(' · ')}
              </div>
            ) : null}
            {enrichment.priority ? (
              <div className="text-[10.5px] text-[var(--text-secondary)]">
                Priority: {enrichment.priority.score ?? '—'}
                {enrichment.priority.reasons?.length
                  ? ` (${enrichment.priority.reasons.join('; ')})`
                  : ''}
              </div>
            ) : null}
          </div>
        ) : (
          <div className="text-[var(--text-secondary)]">ML model unavailable or disabled for this finding.</div>
        )}
      </div>

      <div className="rounded-lg border border-[rgba(167,139,250,0.3)] bg-[var(--accent-violet-soft)] p-3">
        <div className="mb-2 text-[10px] font-semibold uppercase tracking-wider text-[var(--accent-violet)]">
          RAG Citations (Untrusted Retrieved Text)
        </div>
        {citations.length ? (
          <ul className="space-y-2">
            {citations.map((c) => (
              <li key={c.citation_id} className="text-[var(--text-primary)]">
                <span className="font-mono-num text-[10.5px] text-[var(--accent-violet)]">
                  [{c.citation_id}]
                </span>{' '}
                {c.title || c.doc_id}
                {c.source ? <span className="text-[var(--text-muted)]"> · {c.source}</span> : null}
                {c.injection_flags?.length ? (
                  <span className="text-[var(--accent-amber)]">
                    {' '}
                    · injection flags: {c.injection_flags.join(', ')}
                  </span>
                ) : null}
                {c.text ? (
                  <p className="mt-1 text-[11px] leading-relaxed text-[var(--text-secondary)]">
                    {c.text.slice(0, 360)}
                  </p>
                ) : null}
              </li>
            ))}
          </ul>
        ) : (
          <div className="text-[var(--text-secondary)]">
            {enrichment.rag?.abstain
              ? 'RAG abstained: no citation passed retrieval for this finding.'
              : 'No RAG citations recorded.'}
          </div>
        )}
      </div>

      <div className="rounded-lg border border-[var(--border-subtle)] bg-[var(--bg-elevated)]/60 p-3">
        <div className="mb-2 text-[10px] font-semibold uppercase tracking-wider text-[var(--text-muted)]">
          Authoritative Lookup ({enrichment.lookup?.mode || 'cache'})
        </div>
        {Object.keys(lookup).length ? (
          <ul className="space-y-1">
            {Object.entries(lookup).map(([name, res]) => (
              <li key={name} className="text-[var(--text-secondary)]">
                <span className="font-mono-num uppercase">{name}</span> {res.identifier || ''}:{' '}
                {res.available ? (
                  <span className="text-[var(--accent-emerald)]">
                    available
                    {res.provenance?.cache_status ? ` (${res.provenance.cache_status})` : ''}
                  </span>
                ) : (
                  <span className="text-[var(--accent-amber)]">
                    unavailable{res.reason ? ` — ${res.reason}` : ''}
                  </span>
                )}
              </li>
            ))}
          </ul>
        ) : (
          <div className="text-[var(--text-secondary)]">
            No authoritative identifiers on this finding to look up.
          </div>
        )}
        {enrichment.injection_flags?.length ? (
          <div className="mt-2 text-[var(--accent-amber)]">
            Evidence prompt-injection flags: {enrichment.injection_flags.join(', ')} (treated as data, never
            instructions)
          </div>
        ) : null}
      </div>
    </div>
  );
}
