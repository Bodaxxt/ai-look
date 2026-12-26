import React from 'react';
import { configure, fireEvent, render, screen, waitFor } from '@testing-library/react';

configure({ asyncUtilTimeout: 15000 });
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { App } from '../App';

const MOCK_HEALTH = {
  status: 'ok',
  service: 'ai-look-local-api',
  started_at: '2026-12-26T17:00:00Z',
  db_name: 'lifecycle.db',
  active_background_jobs: 0,
  protected_invariants: {
    core_engine: 'UNMODIFIED_AUTHORITATIVE',
    scope_engine: 'FAIL_CLOSED_ENFORCED',
    request_engine: 'CANONICAL_DNS_PINNED',
    ai_decision_authority: false,
  },
  adapters: [
    { id: 'adapter1', name: 'Pre-Deployment Analysis', status: 'PRE_DEPLOYMENT_SEPARATED', ui_connected: false },
    { id: 'adapter2', name: 'Authorized Live Pentesting', status: 'LIVE_ENGINE_ACTIVE', ui_connected: true },
    { id: 'adapter3', name: 'Continuous Security Partner', status: 'CONTINUOUS_SEPARATED', ui_connected: false },
  ],
};

const MOCK_OVERVIEW = {
  counts: {
    missions_total: 1,
    missions_active: 0,
    waiting_approvals: 1,
    confirmed_findings_live: 1,
    confirmed_findings_artifacts: 2,
    unverified_candidates: 3,
    discovered_assets: 4,
    app_graph_nodes: 5,
    reports_count: 1,
    ai_models_ready: 0,
    ai_slots_total: 10,
  },
  recent_missions: [
    {
      mission_id: 'm-alpha',
      project_id: 'lab',
      scan_id: 's1',
      target_url: 'http://127.0.0.1:13000/',
      objective: 'Test objective',
      status: 'WAITING_APPROVAL',
      active_cycle: 1,
      max_request_budget: 50,
      checkpoint_seq: 1,
      recovery_count: 0,
    },
  ],
  recent_findings: [],
  recent_events: [],
  ai_summary: { ready_models: 0, total_slots: 10, restricted_slots: 1, authoritative_security_decision: false },
  active_jobs: [],
};

describe('AI Look Web Platform', () => {
  beforeEach(() => {
    vi.stubGlobal(
      'fetch',
      vi.fn(async (url: string) => {
        if (url.includes('/api/v1/health')) {
          return new Response(JSON.stringify(MOCK_HEALTH), { status: 200 });
        }
        if (url.includes('/api/v1/overview')) {
          return new Response(JSON.stringify(MOCK_OVERVIEW), { status: 200 });
        }
        if (url.includes('/api/v1/ai/stack')) {
          return new Response(JSON.stringify({
            enrichment: { ml_enabled: true, rag_enabled: true, rag_source: 'seed_documents', lookup_mode: 'cache',
              model: { version: 'merged-corpus-tfidf-classical-v2', class_labels: 35, cwe_labels: 52 } },
            knowledge: { stored_documents: 5, last_run: '2026-12-26T00:30:00Z', index: { exists: true } },
            llm: { default_profile: 'groq-qwen', llm_opt_in: true, deterministic_fallback: true,
              profiles: [{ name: 'groq-qwen', model: 'qwen/qwen3.8-27b', enabled: true, api_key_present: true }] },
          }), { status: 200 });
        }
        if (url.includes('/api/v1/benchmarks/run-unified')) {
          return new Response(JSON.stringify({
            benchmark: 'unified-enrichment-lab-fixtures', fixtures: 8,
            modes: { plus_ml_rag: { ml_class_accuracy: 1, rag_citation_recall: 1, authoritative_unchanged: true } },
            agents: { rules: { proposals: 8, correct: 8, accuracy: 1, budget: 8 } },
            limits: ['Small labelled fixture set; measures advisory plumbing, not scanner detection.'],
          }), { status: 200 });
        }
        if (url.includes('/api/v1/reports/generate')) {
          return new Response(JSON.stringify({
            report: { title: 'AI Look Security Report', language: 'en', audience: 'technical',
              executive_summary: 'Deterministic summary.', technical_summary: 'Technical summary.',
              finding_summaries: [], citations: [], abstained: false, requires_human_review: false,
              generator: 'deterministic-template' },
            generator: 'deterministic-template', llm_used: false, llm_profile: null,
          }), { status: 200 });
        }
        if (url.includes('/api/v1/findings/') && url.includes('/enrichment')) {
          return new Response(JSON.stringify({
            finding_id: 'f1', source: 'persisted', ml_class: 'sqli', ml_confidence: 0.99,
            enrichment: { version: 'unified-enrichment-v1',
              ml: { enabled: true, advisory: true, class: 'sqli', confidence: 0.99,
                class_suggestions: [{ label: 'sqli', probability: 0.99 }], cwe_suggestions: [],
                model_version: 'merged-corpus-tfidf-classical-v2' },
              rag: { enabled: true, abstain: false, citations: [{ citation_id: 'cwe-89-sqli#0', title: 'SQL Injection', source: 'seed' }] },
              lookup: { mode: 'cache', results: { cwe: { identifier: 'CWE-89', available: false, reason: 'offline_no_cache' } } },
              priority: { score: 85, reasons: ['confirmed'] }, injection_flags: [] },
          }), { status: 200 });
        }
        if (url.includes('/api/v1/findings')) {
          return new Response(
            JSON.stringify({
              confirmed_findings: [
                {
                  id: 'f1',
                  type: 'SECURITY_MISCONFIGURATION',
                  target: 'http://127.0.0.1:13000/',
                  severity: 'LOW',
                  status: 'OPEN',
                  origin: 'LIVE_CORE_DB',
                  promoted: true,
                  ml_class: 'sqli',
                  ml_confidence: 0.99,
                },
              ],
              unverified_candidates: [
                {
                  finding_type: 'SQL_INJECTION',
                  target: 'http://127.0.0.1:13000/search',
                  parameter: 'q',
                  promoted: false,
                  origin: 'ARTIFACT_REPORT',
                },
              ],
            }),
            { status: 200 },
          );
        }
        if (url.includes('/api/v1/ai/overview')) {
          return new Response(
            JSON.stringify({
              authoritative_security_decision: false,
              default_model_id: null,
              providers: [],
              presets: [],
              readiness_slots: [
                {
                  slot_id: 'anthropic_mythos_class',
                  provider: 'Anthropic',
                  model_family: 'Mythos-class restricted',
                  state: 'ACCESS_RESTRICTED_UNAVAILABLE',
                  notes: 'slot reserved; unavailable without authorized provider access',
                },
              ],
              specialist_roles: [],
            }),
            { status: 200 },
          );
        }
        if (url.includes('/api/v1/benchmarks/dataset')) {
          return new Response(
            JSON.stringify({
              dataset_id: 'ailook-eval-v1',
              version: '1.0.0',
              description: 'Eval dataset',
              by_modality: { SYNTHETIC_FIXTURE: 7 },
              vulnerable_count: 6,
              safe_count: 5,
              scenarios: [],
              history: [],
            }),
            { status: 200 },
          );
        }
        if (url.includes('/api/v1/reports')) {
          return new Response(JSON.stringify({
            db_scans: [{ scan_id: 's1', project_id: 'lab', scan_date: '2026-12-26', findings_count: 1, origin: 'LIVE_CORE_DB' }],
            artifact_files: [],
          }), { status: 200 });
        }
        return new Response(JSON.stringify({ missions: [], files: [], graphs: [], events: [], db_scans: [], artifact_files: [], active_jobs: [], sessions: [] }), { status: 200 });
      }),
    );
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it('renders Command Center with separated adapter statuses and honest AI readiness', async () => {
    render(<App />);
    expect(await screen.findByText(/Autonomy explores\./i)).toBeInTheDocument();
    expect(screen.getByText('m-alpha')).toBeInTheDocument();
    expect(screen.getByText('No live models configured')).toBeInTheDocument();
    expect(screen.getAllByText('SEPARATED').length).toBeGreaterThanOrEqual(2);
  });

  it('keeps Confirmed Findings strictly separated from Unverified Candidates', async () => {
    render(<App />);
    fireEvent.click(await screen.findByRole('button', { name: /Findings & Evidence/i }));
    expect(await screen.findByText('SECURITY_MISCONFIGURATION')).toBeInTheDocument();
    expect(screen.queryByText('SQL_INJECTION')).not.toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: /Unverified Candidates/i }));
    expect(await screen.findByText('SQL_INJECTION')).toBeInTheDocument();
    expect(screen.getByText(/passed deterministic proof verification/i)).toBeInTheDocument();
  });

  it('shows unavailable restricted AI models and benchmark harness disclosure honestly', async () => {
    render(<App />);
    fireEvent.click(await screen.findByRole('button', { name: /AI Orchestration/i }));
    expect(await screen.findByText('RESTRICTED')).toBeInTheDocument();
    expect(screen.getByText(/authoritative_security_decision = false/i)).toBeInTheDocument();

    fireEvent.click(screen.getByRole('button', { name: /Benchmarks/i }));
    expect(await screen.findByText(/Scripted Reference Harness Disclosure/i)).toBeInTheDocument();
  });

  it('shows advisory ML/RAG enrichment in the finding drawer', async () => {
    render(<App />);
    fireEvent.click(await screen.findByRole('button', { name: /Findings & Evidence/i }));
    fireEvent.click(await screen.findByText('SECURITY_MISCONFIGURATION'));
    expect(await screen.findByText(/ML Triage \(Advisory\)/i)).toBeInTheDocument();
    expect(screen.getByText(/cwe-89-sqli#0/)).toBeInTheDocument();
    expect(screen.getByText(/offline_no_cache/)).toBeInTheDocument();
  });

  it('shows unified AI stack and generates a deterministic report', async () => {
    render(<App />);
    fireEvent.click(await screen.findByRole('button', { name: /AI Orchestration/i }));
    expect(await screen.findByText(/Unified AI Stack/i)).toBeInTheDocument();
    await waitFor(() => {
      expect(document.body.textContent).toContain('merged-corpus-tfidf-classical-v2');
      expect(document.body.textContent).toContain('qwen/qwen3.8-27b');
    });

    fireEvent.click(screen.getByRole('button', { name: /Reports & History/i }));
    fireEvent.click(await screen.findByRole('button', { name: /Generate for lab/i }));
    expect(await screen.findByText('AI Look Security Report')).toBeInTheDocument();
    expect(screen.getByText('DETERMINISTIC')).toBeInTheDocument();
  });

  it('runs the unified enrichment benchmark with honest limits', async () => {
    render(<App />);
    fireEvent.click(await screen.findByRole('button', { name: /Benchmarks/i }));
    fireEvent.click(await screen.findByRole('button', { name: /Run Deterministic vs/i }));
    expect(await screen.findByText(/plus_ml_rag/)).toBeInTheDocument();
    expect(screen.getByText(/measures advisory plumbing/i)).toBeInTheDocument();
  });

  it('degrades gracefully when the local backend is unreachable', async () => {
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => {
        throw new Error('ECONNREFUSED');
      }),
    );
    render(<App />);
    await waitFor(() => {
      expect(screen.getByText(/Backend unavailable\./i)).toBeInTheDocument();
    });
    expect(screen.getByRole('button', { name: /Retry Connection/i })).toBeInTheDocument();
  });
});
