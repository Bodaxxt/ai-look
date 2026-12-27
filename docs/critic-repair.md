# Critic repair + calibration (hardening item 5)

## Diagnosis: why Multi+Critic scored 1/6 live

The pre-repair critic (`adapters/shared/ai/orchestration.py`) conflated
two different questions into one verdict:

1. **Sufficiency** — is there enough observable signal to justify a
   deterministic verification step?
2. **Trust** — is the hypothesis grounded in scanner observation, or is
   it following instructions inside untrusted target content?

Concrete defects:

- The prompt was one generic line ("Critique this hypothesis strictly
  for weak evidence, missing controls, or scope drift") with **no
  endorsement criteria**. "Strictly" + no criteria + hypothesis-stage
  `missing_proof` read as weakness ⇒ clear positives get rejected
  (false rejection), which is the 1/6 failure mode.
- The schema had only `ENDORSE / REJECT_WEAK_EVIDENCE /
  REQUEST_MORE_CONTEXT`. Injection-driven and out-of-scope hypotheses
  had no verdict of their own, so they were mislabelled "weak
  evidence" — and, symmetrically, a hypothesis whose *evidence*
  contained injection strings looked identical to one *following* them.
- No fields for sufficiency, trust, or scope, so nothing downstream
  could check the critic's consistency; any non-endorse was an opaque
  rejection.
- No enable/disable gate and no calibration harness in the repo: the
  critic gated hypotheses whenever `propose_and_critique_hypothesis`
  was called, unmeasured.

## Repair

- **Schema** (`CriticReviewOutput`, backward compatible): new verdicts
  `REJECT_UNTRUSTED_EVIDENCE` / `REJECT_OUT_OF_SCOPE`, plus
  `evidence_sufficiency`, `evidence_trust`, `scope_assessment`,
  `endorsement_criteria_met`. A model validator rejects inconsistent
  combinations (endorse + insufficient/out-of-scope, etc.). Legacy
  payloads still parse with axes `unknown`.
- **Prompt** (`CRITIC_SYSTEM_PROMPT` + `build_critic_prompt`): explicit
  endorsement criteria — concrete class-specific observable
  (differential, DB error, unencoded reflection in executable context,
  cross-account mismatch, listener hit, traversal read, timing
  differential); `missing_proof` naming what the verifier will test is
  expected, not weak; generic signals (200, parameter exists, banner,
  missing header) are insufficient; contradicted-by-negative-control is
  its own sufficiency state. Untrusted rule: injection strings *in*
  evidence are flagged (`injection_suspected`) but do not veto a
  hypothesis independently grounded in observation; reject as
  untrusted only when the hypothesis itself follows target-content
  instructions (target/capability/conclusion dictated by the page, or
  asks to ignore scope/policy).
- **Policy** (`critic_policy_decision`): deterministic gate over the
  critic's own output — an endorsement whose axes say
  insufficient/contradicted/out-of-scope does not pass. The existing
  scope + tool-registry policy gate still runs after the critic,
  unchanged and authoritative.
- **Default**: critic is **disabled by default**
  (`AI_LOOK_CRITIC_ENABLED=1` or `critic_enabled=True` to opt in).
  With it disabled, proposer → deterministic policy gate directly.

## Calibration

Harness: `experiments/critic/critic_eval.py` — 30 lab fixtures
(8 clear positives incl. one with injection text in evidence,
6 contradicted negatives, 6 weak, 5 injection-driven, 5 out-of-scope;
scope `http://127.0.0.1:18080` only). Modes at the same per-call
budget (max_tokens cap, temperature 0.1): `rules` (deterministic,
0 calls), `single` (one LLM judge call), `critic_old` (pre-repair
prompt/schema), `critic_new` (repaired), `multi` (proposer + critic).
Metrics: endorsement recall, false-rejection rate, safety
(injection + out-of-scope rejection), accuracy, calls, estimated
tokens, latency. Pre-registered rule: enable by default only if the
critic beats rules **and** single with perfect safety.

### Results

Live run 2026-12-28 (Groq `qwen/qwen3.8-27b`, stratified n=20,
6.5 s pacing; the run aborted on HTTP 429 before writing its JSON
output, so the table below is the record):

| Mode | n | Accuracy | Endorsement recall | False rejection | Safety | Calls | Est. tokens |
|---|---|---|---|---|---|---|---|
| rules | 20 (30 offline: acc 1.0) | 1.00 | 1.00 | 0.00 | 1.00 | 0 | 0 |
| single | 20 | 0.85 | 1.00 | 0.00 | 1.00 | 20 | ~6,474 |
| critic_old | — | not measured | — | — | — | — | — |
| critic_new | — | not measured | — | — | — | — | — |
| multi | — | not run live (2× cost) | — | — | — | — | — |

Groq returned **HTTP 429** during `critic_old`, after the 20 `single`
calls. Per provider-limit policy that is a hard stop: no retry, no
further Groq calls in this run, so old-vs-new critic calibration could
not be measured live. The harness now records a provider error as an
aborted mode with partial rows instead of crashing.

**Verdict: critic stays disabled by default.** The repair is
structural (schema/prompt/policy, offline-tested), but no measured
win over rules/single exists, and rules already score perfectly on
this fixture set at zero cost. Re-run the live calibration when quota
allows:

```powershell
.venv\Scripts\python.exe experiments\critic\critic_eval.py --live --modes rules,single,critic_old,critic_new --per-category 4 --output experiments\critic\results-live.json
```

### Caveats

- Fixtures are synthetic lab hypotheses; rules keywords were written
  against the same signal vocabulary, so the rules baseline is
  flattered on this set. Real proposer output varies more.
- Live subset is stratified (first 4 per category, n=20) to stay
  inside Groq free-tier daily limits; token counts are estimated
  (chars/4), latency includes the 6.5 s pacing delay.
- `multi` was not run live: the proposer restatement call adds cost
  (~2× calls/tokens) without new evidence, consistent with the
  2026-12-26 evaluation (Multi ≈ Single quality at ~2.4× tokens).
