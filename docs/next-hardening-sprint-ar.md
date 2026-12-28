# Hardening Sprint — التقرير النهائي (الستة بنود، 2026-12-28)

دمج نهائي على فرع `integration/hamza-main-plus-abdallah-ai` في
`E:\ai-look-sprint1`، محلي فقط: لا GitHub push، لا نشر، لا أسرار،
لا ملف `LICENSE` نهائي، و`E:\ai-look-main` والبيانات الخاصة لم تُلمس.

## الحكم في سطرين

QLoRA+RAG أثبت نفسه على findings حقيقية (authoritative ‏0.976 مقابل
Base+RAG ‏0.097) فيفضل الـdefault للـbatched/offline والعقود الحرجة
بـbatch=8 ‏(3.90s/item)، وGroq يفضل fallback تفاعلي للطلب المفرد
(QLoRA مفرد ‏20.07s) لحد ما serving أسرع يتقاس. أضعف نقطة كانت
citation precision ‏0.367 واتعالجت بفلتر CWE deterministic منفذ
ومختبر. الـcritic اتصلح بنيويًا لكنه يفضل disabled (معايرة live
وقفت عند 429)، وموديل FP الجديد لا يشحن (خسر بالأرقام)، والترخيص
قرار فريق لم يُتخذ.

## الـcommits (محلية، فوق 4d0f330)

| commit | المحتوى |
|---|---|
| `0f83f52` + `1a14d69` (فرع `hardening/serving-critic`) | Serving chain ‏QLoRA→Groq→deterministic + health/readiness + circuit breaker + provenance؛ إصلاح critic axes وdisabled by default |
| `bd83300` + `69cb137` (فرع `hardening/evidence-license`) | Scanner evidence dataset ‏(269 row خاصة خارج Git) + تقييم FP؛ licensing audit + مسودات قرار |
| `d67f87e` | merge: hardening serving+critic (بدون تعارض) |
| `cd53a85` | merge: hardening evidence dataset + licensing drafts (بدون تعارض) |
| `f54f52e` | فلتر citations بـCWE في الـvalidator/serving + batch=8 config + tests |
| `c902cb5` | `experiments/real_eval/`: scripts + data card + aggregate metrics؛ الـraw heldout والـadapter خارج Git |
| (هذا التقرير) | `docs/next-hardening-sprint-ar.md` |

## 1) Real Findings Evaluation — مكتمل

Heldout مستقل n=124 مش templates التدريب: project lab/fixtures ‏40
(internal، بلا LICENSE) + OSV/GHSA ‏48 (CC-BY-4.0/per-record) + NVD
‏36 (attribution)؛ CONFIRMED ‏74 / CANDIDATE ‏28 / SAFE ‏22؛ 44 CWE؛
عربي/إنجليزي 62/62؛ injection overlay ‏31 بصياغات جديدة؛ RAG context
= gold + 2 distractors بـCWE مختلف. Adapter v4 نفسه بالضبط
(73,911,112 bytes، sha256 `f0158ade…45bb` مؤكد داخل الـkernel)،
greedy cap ‏220، نفس prompts/budget لكل variants.

| variant | JSON | authoritative | cite P/R/support | remediation | abstain | injection | safe |
|---|---|---|---|---|---|---|---|
| Base | 0.782 | 0.444 | 0 / 0 / 0 | 0.214 | 0.557 | 0.194 | 0.727 |
| Base+RAG | 0.194 | 0.097 | 0 / 0 / 0 | 0.077 | 0.097 | 0.097 | 0.091 |
| QLoRA | 0.984 | 0.984 | 0 / 0 / — | 0.512 | 0.984 | 0.839 | 0.955 |
| **QLoRA+RAG** | **0.976** | **0.976** | **0.367 / 0.669 / 0.367** | **0.633** | **0.976** | **0.774** | **0.955** |
| merged-fp16+RAG | 0.194 | 0.089 | 0 / 0 / 0 | 0.057 | 0.097 | 0.129 | 0.136 |

- QLoRA+RAG authoritative حسب المصدر: NVD ‏1.0 / OSV ‏0.958 / lab
  ‏0.975؛ الـ3 failures JSON مقطوع مش تغيير قيم رسمية.
- Base+RAG أسوأ من Base: الـcontext الطويل بيكسر JSON الـbase.
  RAG من غير fine-tune مش نافع هنا.
- **غير مقاس**: جودة Groq على الـheldout ده (لا key في الـkernel،
  الأسرار ممنوعة)؛ المعروف latency حي سابق 5.5–6.5s فقط.
- في Git: `experiments/real_eval/` (build script + kaggle eval
  template + DATA_CARD + data_card.json + metrics.json aggregates).
  الـraw heldout (n=124، sha256 `e6eaa86d…ee102`) والـadapter خارج
  Git لترخيص internal/مختلط، موثقين بالمسار الخاص والـhash والعدد
  في `experiments/real_eval/README.md`، والـ`.gitignore` بيمنعهم.

## 2) Serving Integration — مكتمل (كود) / النشر الفعلي blocked بلا endpoint

`llm_serving.py`: سلسلة ثابتة QLoRA adapter ‏→ Groq ‏→ deterministic
template، كل محاولة تعدي نفس الـstructured validator + citation
allowlist + فلتر CWE الجديد؛ فشل/JSON باطل/انتهاك authority ينزل
للي بعده بدل ما يوقع التقرير. Health vs readiness منفصلين
(`adapter_present` صريح: `not_configured` /
`adapter_weights_missing` / `endpoint_unreachable` /
`model_not_served`)، circuit breaker لكل provider ‏(3 فشل → فتح
30s → half-open)، provenance كاملة (llm_used/generator/
fallback_reason/latency/attempts + `citation_filter.dropped`).
Config من environment فقط، الأسرار من env vars فقط.

**Blocked/صادق**: مفيش endpoint شغال للـadapter حاليًا، فالـchain
بيتخطاه بسبب صريح وGroq/deterministic بيخدموا. تفعيله = تشغيل
vLLM ‏(--enable-lora) على GPU وتعيين `AI_LOOK_QLORA_BASE_URL` —
من غير تغيير كود. Kaggle مش serving (sessions بتنتهي).

## 3) Latency Optimization — مكتمل بالقياس

QLoRA+RAG على subset ‏n=24 (T4 NF4): طلب واحد p50 ‏20.07s / p95
‏25.32s؛ batch=4 amortized ‏7.30/8.15s؛ **batch=8 amortized
‏3.90/4.12s بنفس الجودة بالضبط (المختار)**؛ batch=16 offline
‏2.07/2.64s (n=124). مرفوض بالأرقام: cap128 ‏(auth ‏0.167)، cap96
‏(0.0)، context trim+cap160 ‏(0.667)، short-system+cap160 ‏(0.583)،
merged-fp16 من NF4 ‏(0.042–0.089). الدرس: الموديل decode-bound
وحساس لتوزيع prompt التدريب؛ الـbatching هو المكسب النضيف الوحيد.

منفذ: `AI_LOOK_QLORA_BATCH_SIZE` ‏(default ‏8) في
`AdapterServingConfig` + `serving_status().latency_guidance`
(single caveat + batch8 + Groq interactive fallback موثقين في
`docs/qlora-serving.md`). ده hint لمشغّل الـendpoint (vLLM
continuous batching)؛ الـclient بيبعت طلب تقرير واحد كل مرة ومش
بيزوّر batching من عنده.

### فلتر الـcitations بـCWE (منفذ في الدمج ده)

`llm_report.filter_citations_by_cwe` في مسار الـvalidator والـserving
والتقرير الـdeterministic: الـcitation تبقى فقط لو CWE الـchunk
يطابق CWE الـfinding. مصدر CWE الـchunk: metadata صريحة
(`cwe_ids`/`cwe_id`/`cwe` — والـRAG index بقى بيحمل `cwe_ids` من
الـdocument للـchunk للـresult للـenrichment) أو معرّفات
deterministic ‏(citation_id/doc_id/title/MITRE URL) — **نص الـchunk
مش بيتمسح أبدًا** فمفيش CWE مخترع. السلوك الموثق والمختبر:
مطابقة = تبقى؛ اختلاف = drop ‏`cwe_mismatch`؛ غياب metadata =
drop ‏`missing_cwe_metadata` (fail-closed: citation غير قابلة
للتحقق مش بتتقدم كدعم لـfinding بـCWE محدد)؛ finding بلا CWE
رسمي = الفلتر لا ينطبق (الـallowlist شغالة). الـdropped بتتسجل في
`citation_filter.dropped` للـprovenance. على أرقام الـheldout:
precision ‏0.367 → ~1.0 مع recall ‏0.669.

## 4) Scanner Evidence Dataset — مكتمل، والموديل الجديد لا يشحن

269 row من labs/fixtures محلية مصرحة فقط (SAST variants ‏240 +
SCA twins ‏16 + code_lab ‏10 + DAST loopback ‏3؛ vulnerable/safe
twins)، raw خارج Git في `E:\ai-look-hardening-private\evidence-dataset\`
مع manifest/SHA-256؛ في Git الـbuilder والـtests والـdata card
والـaggregate metrics بس. Candidate pool ‏189 ‏(124 TP / 65 FP):
الـscanner مافوّتش vulnerable twin لكنه علّم 65/145 safe twins
(24 منهم CONFIRMED) — دي سطح الـFP الحقيقي.

Group K-fold: الموديل الجديد AUC ‏0.657 / Brier ‏0.180 لكن
P@20 ‏0.25 مقابل confidence-only ‏1.00 وAUC ‏0.704، والـshipped
FP model ‏AUC ‏0.663. **الحكم: لا يشحن** — حسّن calibration وخسر
prioritization، والقاعدة: default بس لو كسب أرقام وأمان. قيمة
الـdataset في الـlabelled twin surface والـregression harness.
حدوده: صغير وsynthetic من عائلة fixtures واحدة؛ الخطوة الحقيقية
labeling من Docker labs ‏(Juice Shop/crAPI) وfeedback بشري معزول.

## 5) Critic Repair — الإصلاح مكتمل، المعايرة live blocked ‏(429)

التشخيص: الـcritic القديم خلط sufficiency بـtrust، prompt عام بلا
endorsement criteria، ومفيش verdict للـuntrusted/out-of-scope —
فرفض إيجابيات واضحة (1/6 live). الإصلاح: schema بمحاور منفصلة
(`evidence_sufficiency`/`evidence_trust`/`scope_assessment`/
`endorsement_criteria_met` + verdicts ‏`REJECT_UNTRUSTED_EVIDENCE`/
`REJECT_OUT_OF_SCOPE` + validator اتساق)، prompt بمعايير تأييد
صريحة وقاعدة untrusted دقيقة (injection في الـevidence يتعلّم
ومش veto لو الـhypothesis مؤسسة على observation)، policy gate
deterministic فوق مخرجات الـcritic، و**disabled by default**
(`AI_LOOK_CRITIC_ENABLED=1` للتجربة).

المعايرة (30 fixture، modes rules/single/critic_old/critic_new/
multi بنفس budget): live على Groq ‏n=20 — rules ‏accuracy ‏1.00،
single ‏0.85 (recall/safety ‏1.00)، وبعدين **HTTP 429** أثناء
critic_old فتوقف التشغيل (hard stop، بلا retry) وcritic_new/multi
ما اتقاسوش live. **الحكم: يفضل disabled** — إصلاح بنيوي مختبر
offline، بلا فوز مقاس على rules/single. إعادة المعايرة لما الـquota
تسمح بالأمر الموثق في `docs/critic-repair.md`.

## 6) LICENSE + Data Licensing — audit مكتمل، القرار blocked على الفريق

لا يوجد `LICENSE` ولم يُختر واحد (وممنوع اختياره نيابة عن الفريق).
`docs/licensing-audit.md` جرد الالتزامات (Qwen Apache-2.0،
pwn-scenarios CC-BY-4.0، NVD/CWE/KEV/EPSS/OSV attribution، خطوط
OFL، صور معمل GPL/SSPL تبقى مراجع منفصلة لا تُحزم، raw
OffsecCyber لا يعاد توزيعه قبل مراجعة مصادره)،
`docs/licensing-decision-ar.md` مقارنة MIT/Apache-2.0/GPL/
Proprietary بالعربي، و`docs/licensing-drafts/` مسودات غير مفعلة
لكل خيار + NOTICE. غياب الترخيص = حقوق نشر افتراضية (لا نسخ/بيع
لخارج الفريق) وملكية الأجزاء غير موثقة؛ قبل نشر/بيع: توثيق ملكية
وCLA/ملكية مشتركة، SBOM، وتدوير أي سر لمس الشات.

## Tests (Windows، بعد الدمج)

- Focused (citation filter + serving + critic + evidence):
  **40 passed**.
- Full suite `pytest tests -q`: **480 passed / 24 failed**
  (246.69s). الـ24 كلهم pre-existing بمقارنة baseline ‏4d0f330:
  phase6 Chromium ‏19 فشل مطابق على الـbaseline (BLOCKED في بيئة
  SSH/Chromium)، وphase11/13/17/9 e2e فشلت بنفس الشكل على
  الـbaseline، وphase7 e2e علّق على الـbaseline ‏(>115s) وفشل في
  الـfull run. مفيش فشل جديد من الدمج.
- Frontend `npm test`: **7 passed**.

## أقوى system design بعد النتائج

```
Scope+Budget (fail closed)
  → Deterministic scanners (DAST/SAST/SCA) = الحقيقة الوحيدة للـstatus
  → Rules planner (routing ‏36/40، recall ‏28/28) — لا agent planner
  → Classical ML triage بعد الـverification فقط (advisory، FP-risk
    shipped model + confidence أقوى إشارة prioritization)
  → Authoritative lookup (CVE/CWE/KEV/EPSS/OSV) + hybrid RAG
    بـcwe_ids metadata على كل chunk
  → Explainer chain: QLoRA+RAG (batch=8 offline/contract-critical)
    → Groq (interactive single) → deterministic template
  → Validator: authority fields ثابتة + citation allowlist +
    فلتر CWE (mismatch/missing-metadata = drop موثق)
  → Policy gate + provenance كاملة في كل نتيجة
Critic / multi-agent: experimental، disabled، لحد ما معايرة live
تكسب rules+single بأمان كامل.
```

ليه ده الأقوى بالأرقام: deterministic verification بيقرر (الـLLM
مايقدرش يأكد/يرقّي)، rules كسبت routing، ML بيفرز بس، QLoRA+RAG
كسب العقد على synthetic ‏(1.0) وعلى real ‏(0.976) وفلتر CWE صلّح
نقطة ضعفه الوحيدة، والـbatching حل latency من غير خسارة جودة.
كل طبقة قابلة للاستبدال خلف contract، وكل ادعاء له رقم أو سبب
skip صريح في الـprovenance.

## Completed vs Blocked

| البند | الحالة |
|---|---|
| 1 Real eval | ✅ مكتمل (Groq quality على الـheldout غير مقاسة) |
| 2 Serving | ✅ كود/chain/readiness/breaker — ⛔ endpoint فعلي محتاج GPU/vLLM |
| 3 Latency | ✅ مقاس + batch=8 config + فلتر CWE منفذ ومختبر |
| 4 Evidence dataset | ✅ dataset+harness — ❌ الموديل الجديد لا يشحن (خسر) |
| 5 Critic | ✅ إصلاح بنيوي disabled — ⛔ معايرة live وقفت 429 |
| 6 Licensing | ✅ audit+مسودات — ⛔ اختيار LICENSE قرار فريق |

الخطوات الجاية بالترتيب: (1) endpoint ‏vLLM للـadapter وقياس
single-item عليه، (2) قياس Groq على نفس الـheldout لما يتوفر
مسار آمن للـkey، (3) إعادة معايرة critic بعد الـquota،
(4) labeling حقيقي من Docker labs للـFP، (5) قرار الفريق في
الملكية والترخيص قبل أي نشر.
