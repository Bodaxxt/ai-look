# Licensing Audit — ai-look (hardening item 6)

Status: **audit only. No license has been chosen for ai-look, and no `LICENSE`
file exists in the repo root.** This document inventories third-party
obligations so the team can decide (see `licensing-decision-ar.md`).
Not legal advice; verify with counsel before commercial release.
Audit date: 2026-12-28, base commit `4d0f330`.

Method: direct dependencies from `requirements*.txt` + `website/package.json`,
transitive frontend licenses from `website/package-lock.json` (298 packages,
every entry carries a license field), Python licenses from installed package
metadata (versions may differ slightly from pins — re-verify at release with
an SBOM tool), dataset/model provenance from `ml_bigdata.py`,
`models/ml_triage.json`, `experiments/qlora/`, `knowledge.py`, and
`lab/docker-compose.yml`.

## 1. Python dependencies (direct)

| Package | Used for | License | Obligation |
|---|---|---|---|
| pydantic | core models | MIT | retain notice |
| aiosqlite | storage | MIT | retain notice |
| httpx / httpcore | HTTP engine | BSD-3-Clause | retain notice, no endorsement |
| playwright | XSS browser verification | Apache-2.0 | retain notice/NOTICE, patent grant |
| pyyaml | config | MIT | retain notice |
| fastapi | web API | MIT | retain notice |
| uvicorn | ASGI server | BSD-3-Clause | retain notice |
| pytest / pytest-asyncio | tests (dev only) | MIT / Apache-2.0 | dev only |
| scikit-learn | ML training only | BSD-3-Clause | retain notice |
| pyarrow | ML training only | Apache-2.0 | retain notice/NOTICE |
| lightgbm | ML training only | MIT | retain notice |
| xgboost | ML training only | Apache-2.0 | retain notice/NOTICE |

Runtime ML inference is stdlib + JSON artifact, so training-only deps do not
ship in a runtime bundle unless the team packages them. No copyleft (GPL/LGPL)
in direct Python deps. Transitive Python deps were not fully resolved (no
lockfile) — generate an SBOM (`pip-licenses` / CycloneDX) before release;
that is a blocker for a defensible NOTICE file.

## 2. Frontend dependencies (`website/`)

Direct: react, react-dom, framer-motion, recharts (MIT); lucide-react (ISC);
@fontsource/inter, @fontsource/jetbrains-mono, @fontsource/space-grotesk
(**OFL-1.1** fonts — see §6); dev: tailwindcss, vite, vitest,
@testing-library/*, jsdom (MIT), typescript (Apache-2.0).

Transitive (package-lock, 298 packages): MIT 245, ISC 20, Apache-2.0 6,
BSD-3-Clause 4, BSD-2-Clause 2, OFL-1.1 3, 0BSD 2, MPL-2.0 12, CC-BY-4.0 1,
BlueOak-1.0.0 1, MIT-0 1, MIT AND ISC 1. No GPL/AGPL/SSPL.

Notable:
- **MPL-2.0**: `lightningcss` (+ platform binaries) — dev/build only via
  Tailwind. MPL is file-level copyleft: using it unmodified as a build tool
  does not copyleft ai-look code; if its source is modified and distributed,
  those files stay MPL-2.0.
- **CC-BY-4.0**: `caniuse-lite` (dev data) — attribution if redistributed.
- **BlueOak-1.0.0 / 0BSD / MIT-0**: permissive, minimal notice duties.

## 3. Datasets behind `models/ml_triage.json`

Raw corpora are Git-ignored/private; the shipped artifact is a 1.37 MB JSON
model trained on them. Model weights trained on data are generally not a
copy of the data, but attribution/terms below still apply to the product,
and redistributing the raw corpus is a different question from shipping the
model.

| Source | License/terms (as recorded in code) | Risk |
|---|---|---|
| PentesterFlow/OffsecCyber | Apache-2.0 distribution, **underlying sources mixed** | **Highest data risk.** Apache-2.0 covers the distribution, not necessarily every underlying record. Do not redistribute raw data or claim clean title until underlying sources are reviewed. |
| aeby/pwn-scenarios | CC-BY-4.0 | Attribution required (in NOTICE + model card). |
| NVD CVE feeds 2010–2026 | NVD terms of use | Required notice: "This product uses the NVD API/feeds but is not endorsed or certified by the NVD." |
| Fenrir v2.1 (AlicanKiraz0) | Apache-2.0 | Retain notice; weak labels only. |
| Trendyol instruction dataset | Apache-2.0 | Retain notice; contributed 0 unique supervised rows. |
| SecureCode | **Not used** (explicitly excluded in `experiments/qlora/train_eval.py`) | None, keep it that way unless re-audited. |

## 4. Knowledge feeds (runtime lookup, `knowledge.py`)

NVD, MITRE CWE, CISA KEV, FIRST EPSS, OSV are fetched at runtime and cached
locally (Git-ignored). Obligations: attribution per source (already recorded
in `knowledge.py` SOURCE_TERMS), NVD non-endorsement notice, CWE terms,
OSV per-record source licenses (aggregated data — do not bulk-redistribute
the cache as a dataset). If a hosted/commercial version pre-populates and
ships the cache, re-check each feed's redistribution terms first.

## 5. Model / adapter (QLoRA)

- Base: **Qwen/Qwen2.5-1.5B-Instruct — Apache-2.0** (commercial use allowed,
  retain license/NOTICE, state changes). Qwen2.5-3B was deliberately
  rejected (Qwen Research License, non-commercial) — keep that boundary:
  do not swap in a research-license checkpoint for a commercial build.
- Adapter: trained on 100% synthetic templates authored for ai-look
  (no external dataset), currently unpublished/private. Adapter ownership
  follows the team; distributing it should carry the base model's Apache-2.0
  notice and a model card stating synthetic training data.
- Kaggle: kernel is private; outputs (adapter/metrics) are the team's to
  use per Kaggle terms, but Kaggle is not a production serving license or
  SLA — serving must move to a controlled endpoint (hardening item 2).
- Remote LLM providers (Groq etc.): API terms govern outputs/retention;
  keys stay in env vars, never in Git. Provider output used in reports
  should keep the existing validator/provenance labelling.

## 6. Fonts and assets

No binary assets (images/fonts/media) are tracked in Git. Fonts arrive via
@fontsource packages (Inter, JetBrains Mono, Space Grotesk) under **OFL-1.1**:
bundling/embedding in the web UI is allowed, selling the fonts standalone is
not, and the OFL notice must accompany redistribution. Lucide icons: ISC.

## 7. External tools and lab images (not bundled, pulled at runtime)

| Component | License | Note |
|---|---|---|
| Nuclei + nuclei-templates v3.11.1 | MIT | Governed external adapter; keep attribution if templates are ever vendored. |
| Trivy (referenced in docs) | Apache-2.0 | External tool, not bundled. |
| Juice Shop image | MIT | Lab target only. |
| crAPI images | Apache-2.0 | Lab target only. |
| ModSecurity CRS image | Apache-2.0 | Lab WAF only. |
| **DVWA image** | **GPL-3.0** | Lab target only. Running unmodified is fine; **do not bundle/redistribute a modified DVWA or ship it inside a commercial package** without GPL compliance (source offer). |
| **WebGoat image** | **GPL-2.0-or-later** | Same as DVWA. |
| **mongo:5.0 image** | **SSPL-1.0** (not OSI open source) | Lab dependency of crAPI. Internal/lab use is fine; offering MongoDB itself as a service triggers SSPL §13. Do not make MongoDB a product dependency or bundle it commercially without a commercial license/review. |
| postgres:14-alpine | PostgreSQL License | Permissive. |
| MailHog | MIT | Lab only. |
| python:3.12-alpine (cmdi fixture) | PSF + Alpine packages | Fixture only. |

Lab images are pulled by the operator; ai-look does not redistribute them.
Keep it that way in any installer: reference images, don't embed them,
especially the GPL/SSPL ones.

## 8. Repo hygiene findings

- No `LICENSE`, `NOTICE`, or `COPYING` anywhere; no SPDX headers. Until the
  team chooses, default copyright applies: nobody outside the team has
  permission to copy/redistribute, and the team itself should record
  ownership/contribution terms (who owns Hamza's platform vs Abdallah's AI
  layer, CLA or joint ownership) before any public/commercial step.
- `report_scan_1..4.json` are tracked despite `.gitignore` patterns —
  review for target/evidence data and remove from history if they contain
  anything beyond lab fixtures before publishing.
- `models/ml_triage.json` embeds dataset attribution — keep it.
- Docs reference third-party repos as clean-room references
  (`docs/adapter2-reference-repositories.md`); no vendored third-party code
  was found in the tree. Keep the clean-room claim accurate.

## 9. Before publish / sell — checklist

1. Team chooses a license (decision doc) + records ownership/CLA.
2. Add `LICENSE` + `NOTICE` (attributions: pwn-scenarios CC-BY-4.0, NVD
   notice, CWE/KEV/EPSS/OSV, fonts OFL, Nuclei MIT if vendored, Apache-2.0
   deps' NOTICE contents).
3. Generate SBOM for Python (no lockfile today) and frontend; pin versions.
4. Decide raw-corpus policy: never redistribute OffsecCyber raw data
   without underlying-source review; ship model + attribution only.
5. Remove/replace before commercial bundling: DVWA/WebGoat (GPL) and
   mongo (SSPL) images — keep as operator-pulled lab references or drop.
6. Purge tracked scan reports and any secrets from history; rotate any
   credential that ever touched chat/Git.
7. Model card for QLoRA adapter (Apache-2.0 base, synthetic data) if shipped.
8. Trademark/name check for "ai-look" before commercial use.
