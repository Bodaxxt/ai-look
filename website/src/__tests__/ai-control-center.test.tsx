import React from 'react';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { AIOrchestrationPage } from '../pages/AIOrchestrationPage';
import { ReportsHistoryPage } from '../pages/ReportsHistoryPage';

const PRESETS = [
  {
    preset: 'fastest', name: 'Fastest', lookup_mode: 'cache',
    report: { use_llm: false, llm_profile: null, chain: ['deterministic'] },
    batch_size: 8, summary: 'Deterministic, cache-only.', warnings: ['No LLM explanation.'],
  },
  {
    preset: 'balanced', name: 'Balanced', lookup_mode: 'cache',
    report: { use_llm: true, llm_profile: null, chain: ['qlora-qwen25-1.5b', 'groq-qwen', 'deterministic'] },
    batch_size: 8, summary: 'Chain, cache-only.', warnings: ['QLoRA skipped until serving.'],
  },
  {
    preset: 'highest_accuracy', name: 'Highest accuracy', lookup_mode: 'network',
    report: { use_llm: true, llm_profile: null, chain: ['qlora-qwen25-1.5b', 'groq-qwen', 'deterministic'] },
    batch_size: 8, summary: 'Chain + network lookup.',
    warnings: ['Batch=8 does not change accuracy.'],
  },
];

function controlCenter(active: string) {
  const cfg = PRESETS.find((p) => p.preset === active)!;
  return {
    active_preset: active,
    presets: PRESETS,
    config: {
      lookup_mode: cfg.lookup_mode, report: cfg.report, batch_size: 8,
      batch_note: 'hint', multi_agent_enabled: false, critic_enabled_by_preset: false,
    },
    components: [
      {
        id: 'multi_agent', name: 'Multi-agent orchestration', state: 'experimental',
        enabled: false, health: 'disabled', readiness: 'disabled',
        detail: 'Experimental only.', enable_steps: ['Re-run calibration.'],
        evidence: 'multi 31/40 vs rules 36/40',
      },
      {
        id: 'licensing', name: 'Licensing / ownership', state: 'disabled',
        enabled: false, health: 'pending_team_decision', readiness: 'pending_team_decision',
        detail: 'No LICENSE yet.', enable_steps: ['Team decides.'], evidence: null,
      },
    ],
    serving: null,
  };
}

describe('AI Control Center', () => {
  afterEach(() => vi.unstubAllGlobals());

  it('renders presets + component badges and applies a preset via the backend', async () => {
    let active = 'fastest';
    const calls: Array<{ url: string; body?: string }> = [];
    vi.stubGlobal('fetch', vi.fn(async (url: string, init?: RequestInit) => {
      calls.push({ url, body: init?.body as string | undefined });
      if (url.includes('/api/v1/ai/preset')) {
        active = JSON.parse(String(init?.body)).preset;
        return new Response(JSON.stringify(controlCenter(active)), { status: 200 });
      }
      if (url.includes('/api/v1/ai/control-center')) {
        return new Response(JSON.stringify(controlCenter(active)), { status: 200 });
      }
      if (url.includes('/api/v1/ai/overview')) {
        return new Response(JSON.stringify({
          readiness_slots: [], specialist_roles: [], providers: [], presets: [],
        }), { status: 200 });
      }
      if (url.includes('/api/v1/ai/stack')) {
        return new Response(JSON.stringify({
          enrichment: { ml_enabled: true, rag_enabled: true, lookup_mode: 'cache', model: {} },
          knowledge: {}, llm: { profiles: [], default_profile: 'groq-qwen' },
        }), { status: 200 });
      }
      return new Response('{}', { status: 200 });
    }));

    render(<AIOrchestrationPage />);
    expect(await screen.findByText('AI Control Center')).toBeTruthy();
    expect(screen.getByText('Multi-agent orchestration')).toBeTruthy();
    expect(screen.getByText(/multi 31\/40 vs rules 36\/40/)).toBeTruthy();
    expect(screen.getByText(/Batch=8 does not change accuracy/)).toBeTruthy();

    fireEvent.click(screen.getByRole('button', { name: 'Apply Balanced' }));
    await waitFor(() => expect(screen.getByText(/active preset: balanced/)).toBeTruthy());
    const post = calls.find((c) => c.url.includes('/api/v1/ai/preset'));
    expect(JSON.parse(post!.body!)).toEqual({ preset: 'balanced' });
  });

  it('reports page sends the chosen preset and renders provenance', async () => {
    const calls: Array<{ url: string; body?: string }> = [];
    vi.stubGlobal('fetch', vi.fn(async (url: string, init?: RequestInit) => {
      calls.push({ url, body: init?.body as string | undefined });
      if (url.includes('/api/v1/reports/generate')) {
        return new Response(JSON.stringify({
          report: {
            title: 'T', language: 'en', audience: 'technical',
            executive_summary: 'E', technical_summary: 'TS',
            finding_summaries: [], citations: [], abstained: false,
            requires_human_review: false, generator: 'deterministic-template-fallback',
          },
          generator: 'deterministic-template-fallback', llm_used: false,
          llm_profile: 'chain:qlora-qwen25-1.5b>groq-qwen>deterministic',
          fallback_reason: 'qlora-qwen25-1.5b:adapter_absent:not_configured',
          latency_ms: 12.5, batch_size: 8,
          preset: 'highest_accuracy', preset_applied: 'highest_accuracy',
          preset_config: {
            lookup_mode: 'network', use_llm: true, llm_profile: null,
            chain: ['qlora-qwen25-1.5b', 'groq-qwen', 'deterministic'], batch_size: 8,
          },
          provenance: {
            provider: 'deterministic', generator: 'deterministic-template-fallback',
            fallback_reason: 'qlora-qwen25-1.5b:adapter_absent:not_configured',
            latency_ms: 12.5, preset: 'highest_accuracy', lookup_mode: 'network', batch_size: 8,
            attempts: [{ provider: 'qlora-qwen25-1.5b', outcome: 'skipped', reason: 'adapter_absent:not_configured', latency_ms: 0 }],
          },
          citation_filter: { dropped: [{ citation_id: 'c1', reason: 'cwe_mismatch' }] },
        }), { status: 200 });
      }
      if (url.includes('/api/v1/reports')) {
        return new Response(JSON.stringify({
          db_scans: [{ scan_id: 's1', project_id: 'lab', scan_date: '2026-12-28', findings_count: 1, origin: 'LIVE_CORE_DB' }],
          artifact_files: [],
        }), { status: 200 });
      }
      if (url.includes('/api/v1/audit/events')) {
        return new Response(JSON.stringify({ events: [] }), { status: 200 });
      }
      return new Response('{}', { status: 200 });
    }));

    render(<ReportsHistoryPage refreshTick={0} />);
    const select = await screen.findByDisplayValue('Active preset (backend default)');
    fireEvent.change(select, { target: { value: 'highest_accuracy' } });
    fireEvent.click(await screen.findByRole('button', { name: 'Generate for lab' }));

    expect(await screen.findByText(/preset: highest_accuracy \(applied: highest_accuracy\)/)).toBeTruthy();
    expect(screen.getByText(/provider: deterministic/)).toBeTruthy();
    expect(screen.getByText(/Citation CWE filter dropped 1/)).toBeTruthy();
    expect(screen.getByText(/attempt qlora-qwen25-1.5b: skipped/)).toBeTruthy();
    const post = calls.find((c) => c.url.includes('/api/v1/reports/generate'));
    expect(JSON.parse(post!.body!).preset).toBe('highest_accuracy');
  });
});
