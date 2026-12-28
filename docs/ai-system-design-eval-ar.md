# ai-look — مين يشتغل مع مين؟ بحث + تجربة + System Design

تاريخ التقييم: 2026-12-26. الحالة: محلي على branch
`integration/hamza-main-plus-abdallah-ai`، بدون push.

## الحكم المباشر

الأقوى ليس «كل حاجة شغالة دائمًا». الأقوى المقاس حاليًا هو:

> **Deterministic verification + Rules planner + Classical ML triage + authoritative lookup + RAG citations + Single LLM advisory عند الحاجة + Validator/Policy Gate.**

- **مع بعض يكسبوا** عندما كل مكوّن له وظيفة مختلفة: verifier يقرر، ML يرتّب،
  lookup/RAG يجيب الحقائق، LLM يشرح/يقترح.
- **لوحدهم يخسروا** عندما يتنافسوا على نفس القرار: ML routing كان أضعف من
  rules، وmulti-agent لم يضف دقة لكنه ضاعف tokens/latency، وcritic الحالي
  رفض الإيجابيات.
- **QLoRA لم يُثبت بعد**: kernel التدريب ما زال `queued` على Kaggle؛ لا توجد
  أرقام تدريب/تقييم له حتى الآن. لا يجوز ادعاء أنه كسب أو خسر.
- **Full fine-tuning** ليس default: البحث يدعم QLoRA كطريقة FT الأولى عند
  الحاجة، وRAG للحقائق المتغيرة.

## أرقام التجربة المحلية

### Agent routing — 40 fixtures أصعب

28 positive و12 negative: clear/noisy/misleading/weak/unknown/injection/
out-of-scope. نفس proposal budget، propose-only، policy gate حقيقي.

| Arm | Correct | Accuracy | Positive recall | Negative correct | False proposals | Wrong capability | Est. requests |
|---|---:|---:|---:|---:|---:|---:|---:|
| Rules | 36/40 | 0.900 | 28/28 | 8/12 | 4 | 0 | 53 |
| Single ML | 30/40 | 0.750 | 23/28 | 7/12 | 5 | 5 | 55 |
| Multi ML+RAG | 31/40 | 0.775 | 23/28 | 8/12 | 4 | 3 | 49 |
| Multi + scripted critic | 35/40 | 0.875 | 23/28 | 12/12 | 0 | 3 | 41 |

الاستنتاج: عندما type/CWE معروفان، rules أسرع وأدق. ML confidence كان
مشبعًا قرب 1.0 حتى في weak/misleading، فلا يصلح وحده إشارة abstention.
مكسب critic هنا جاء من قواعد weak-evidence مكتوبة يدويًا، لا من reasoning.
Policy gate رفض 4/4 out-of-scope في كل arm.

### Live LLM subset — 6 fixtures

| Arm | Correct | Calls | Tokens in/out | Latency |
|---|---:|---:|---:|---:|
| Single Groq Qwen | 6/6 | 6 | 1607/406 | 19.4s |
| Multi planner→specialist | 6/6 | 12 | 3876/910 | 64.0s |
| Multi proposer→critic | 1/6 | 12 | 3059/766 | 39.2s |

n=6 صغير جدًا، لكنه red flag واضح: critic الحالي يخلط
«evidence untrusted» مع «evidence insufficient» ويرفض كل شيء. لا يُفعّل
قبل إعادة معايرة prompt وقياس endorsement recall على clear positives.

### Enrichment plumbing — 8 clear fixtures

Deterministic و+ML و+ML/RAG و+LLM mock حافظوا على authoritative fields؛
ML accuracy/top-3 = 1.0 وRAG citation recall = 1.0 على هذه العينة السهلة.
هذا ceiling effect وإثبات توصيل، لا إثبات تفوق واقعي.

### QLoRA — حالة صادقة

- Kernel private: `abdallahayman22/ai-look-qlora-appsec-explainer` v1.
- آخر حالة موثقة 2026-12-26 23:36 Cairo: `queued`.
- Base: `Qwen/Qwen2.5-1.5B-Instruct`، Apache-2.0.
- رُفض Qwen2.5-3B لأن أوزانه Qwen Research License غير التجارية.
- Data: synthetic deterministic فقط، train 300 / heldout 40، عربي/إنجليزي،
  group-heldout phrasing، dedup، injection/candidate/abstention.
- Eval المخطط بنفس 40 heldout: Base / Base+RAG / QLoRA / QLoRA+RAG.
- لا loss ولا metrics ولا adapter حتى يخرج من queue ويكمل.

## البحث: قرارات لا ملخصات

1. QLoRA يحقق غالبًا أداء قريبًا من full FT بذاكرة أقل بكثير؛ لذلك هو
   arm الـFT الأول، وfull FT للمقارنة فقط.
   https://arxiv.org/abs/2305.14314
2. الحقائق الجديدة مكانها RAG/lookup لا الأوزان؛ FT على معرفة مجهولة قد
   يزيد hallucination. https://www.opsware.co/blog/rag-vs-fine-tuning/
3. FT+RAG قد يكملان بعضهما إذا درّبنا النموذج على استخدام evidence ورفض
   distractors والاستشهاد، كما في RAFT. https://arxiv.org/abs/2403.10131
4. Multi-agent مفيد أكثر في مهام متوازية قابلة للتقسيم، وقد يضر المهام
   التسلسلية؛ المقارنة العادلة بنفس tokens/tools/time.
   https://arxiv.org/abs/2512.08296v1
5. عند تساوي thinking-token budget، single-agent كثيرًا ما يساوي أو يكسب
   multi-agent. https://arxiv.org/html/2604.02460
6. Prompt injection عبر tool data خطر مقاس؛ الدفاع الحقيقي policy gate
   وallowlist وbudget في الكود، لا prompt wording.
   https://arxiv.org/html/2406.13352
7. وجود citation لا يعني أنها تدعم الادعاء؛ نقيس citation precision/recall
   وunsupported-claim rate. https://aclanthology.org/2023.emnlp-main.398.pdf
8. Structured output يضمن الشكل لا الحقيقة؛ بعده semantic validator حتمي.

## System Design النهائي

```mermaid
flowchart TD
  A[Operator: scope + authorization + budget] --> B[Scope/Budget Gate fail-closed]
  B --> C[Discovery: crawler + HAR + assets + app graph]
  C --> D[Rules Planner]
  D -->|known type/CWE| E[ToolRegistry Policy Gate]
  D -->|unknown/disagreement| F[Single LLM proposer]
  F --> E
  E --> G[DAST / SAST / SCA workers]
  G --> H[Deterministic Verification]
  H --> I[Core Finding / Candidate + Ledger + Coverage]
  I --> J[Classical ML triage advisory]
  J --> K[Authoritative Lookup cache-first]
  K --> L[ML-guided RAG citations]
  L --> M{Report needed?}
  M -->|no| N[SQLite + Dashboard + SARIF/JSON/CSV]
  M -->|yes, opt-in| O[Base LLM or QLoRA experimental]
  O --> P[Schema + Citation + Authority Validator]
  P -->|pass| N
  P -->|fail| Q[Deterministic report + human review]
  I --> R[Retest / lifecycle]
  S[Knowledge updater] --> L
  T[Human feedback quarantine] -. reviewed only .-> J
  T -. reviewed only .-> L
```

```text
Scope/Budget -> Discovery -> Rules Planner -> Policy Gate -> Workers
                                      ^              |
                         Single LLM --+              v
                                      Deterministic Verification
                                                     |
                              Finding/Candidate + Ledger/Coverage
                                                     |
                              ML triage -> Lookup -> RAG citations
                                                     |
                              Dashboard/Reports <- Validator <- LLM opt-in
```

## مين يكلم مين وبأي ترتيب؟

1. **Operator → Scope/Budget:** target, authorization, expiry, request/time/
   token/cost budget. أي نقص = رفض قبل network.
2. **Discovery → AssetInventory/Ledger:** endpoints/params/forms/HAR graph،
   كل asset مصنف AUTHORIZED أو OUT_OF_SCOPE.
3. **Rules Planner → ToolRegistry:** capability معروفة من type/CWE/surface.
   هذا هو المسار الافتراضي.
4. **Single LLM → Planner فقط عند unknown/disagreement:** يقترح capability
   واحدة بصيغة JSON؛ لا ينفذ ولا يوسع scope.
5. **ToolRegistry → Workers:** يعيد فحص registration/role/schema/scope/
   budget/approval قبل كل tool.
6. **Workers → Deterministic Verifiers:** candidates وevidence منقاة ومحدودة.
7. **Verifier → Core Finding:** وحده يقرر status/severity/CWE/CVSS/fingerprint.
8. **Finding → ML:** class/CWE top-k وFP-risk وpriority adjustment محدود
   [-5,+5]؛ لا حذف ولا تأكيد ولا تخفيض confirmed.
9. **Finding+ML → Lookup:** IDs موجودة أصلًا فقط؛ cache افتراضيًا، network
   opt-in. لا lookup لاقتراح ML أو ID داخل evidence.
10. **Finding+ML+Lookup → RAG:** queries موزونة، citations مع source/license/
    injection flags، وabstention عند ضعف الدليل.
11. **Enriched Finding → Dashboard/Reports:** JSON/CSV/SARIF/HTML.
12. **LLM Report opt-in:** Base Groq حاليًا؛ QLoRA profile تجريبي معطل حتى
    يكسب heldout. المدخل sanitized finding + citations allowlist فقط.
13. **Validator → Report أو Fallback:** schema، authoritative invariance،
    citation existence/support، منع tool/action keys.
14. **Retest → Verifier:** FIXED/REOPENED بقرار deterministic فقط.
15. **Knowledge Updater async:** NVD/KEV/EPSS/OSV/CWE → quarantine →
    candidate index → validation → atomic publish/rollback.
16. **Feedback → Quarantine:** لا تدريب تلقائي؛ مراجعة بشرية ثم dataset
    versioned وheldout جديد.

## عقود الإدخال والإخراج

| Component | Input | Output | Authority |
|---|---|---|---|
| Scope Gate | URL/method/time/budget | allow/deny + reason | حتمي |
| Discovery | authorized seed/HAR | assets/params/forms | لا اختبار |
| Rules Planner | asset + known type/CWE | ToolIntent | اقتراح |
| Single LLM | sanitized unknown context | ToolIntent JSON | اقتراح فقط |
| ToolRegistry | intent + scope/budget | execute/deny | حتمي |
| Verifier | candidate + evidence | confirmed/candidate/inconclusive | القرار الوحيد |
| ML | finding text/features | top-k/confidence/priority adj | advisory |
| Lookup | existing CVE/CWE IDs | facts + provenance | مصدر رسمي |
| RAG | finding + ML + lookup | citations/remediation/abstain | advisory |
| LLM Report | enriched finding + allowlist | structured explanation | advisory |
| Validator | LLM JSON + finding + citations | pass/fallback/human | حتمي |
| Critic | proposal + evidence summary | endorse/request/reject | معطل حاليًا |

## Routing وEscalation

- Known type/CWE + authorized asset → **Rules**.
- Unknown type أو ML/RAG disagreement أو لا rule → **Single LLM proposer**.
- High-impact/state-changing/OPERATOR_REQUIRED أو injection flags →
  **human approval**؛ critic بعد إصلاحه فقط.
- Parallel partitions كبيرة ومستقلة فعلًا → multi-agent تجريبي centralized،
  بنفس budget الكلي، ولا يصبح default إلا بمكسب مقاس.
- Report عربي/إنجليزي → deterministic افتراضيًا؛ LLM opt-in.
- QLoRA → experimental profile معطل؛ يترقى فقط إذا كسب Base+RAG في
  JSON validity وauthoritative violations وcitation faithfulness وabstention
  وinjection resistance دون خسارة recall أو تكلفة غير مبررة.
- أي فشل LLM/RAG/lookup → deterministic fallback مع coverage صريحة، لا
  ادعاء safe.

## Sync / Async / State

- Sync: scope check، tool gate، verification، enrichment الخفيف، validator.
- Async/queue: mission DAG، discovery الكبير، knowledge update، report
  generation الطويل، QLoRA training على Kaggle فقط.
- State: SQLite للـfindings/lifecycle/mission، Ledger للـhypotheses/evidence،
  AssetInventory للسطح، RAG index versioned، model artifacts versioned.
- Cache: lookup TTL، RAG index، ML artifact؛ كل نتيجة تحمل provenance.
- Deployment: scanner/API/dashboard محليًا أو داخل شبكة العميل؛ Kaggle
  للتدريب والتجربة فقط، لا production API.

## ما ينقص للإثبات الأقوى

1. إكمال QLoRA kernel وأرقام Base/Base+RAG/QLoRA/QLoRA+RAG.
2. Heldout أكبر وأقرب للواقع: lab apps حقيقية، benign twins، source/CWE/
   time split، n≥100 للـagent routing وتكرار trials.
3. إصلاح critic prompt ومعايرته قبل أي wiring.
4. Feedback loop مراجع بشريًا لقياس analyst time وFP suppression بأمان.
5. LICENSE ومراجعة تراخيص البيانات قبل نشر أو بيع.

## QLoRA v4 — نتيجة نهائية (2026-12-27)

Kernel خاص: `abdallahayman22/ai-look-qlora-appsec-explainer` Version 4 — complete.
الموديل: Qwen/Qwen2.5-1.5B-Instruct (Apache-2.0)، Tesla T4، NF4 double-quant، LoRA r=16/alpha=32/dropout=0.05، 3 epochs، lr=1e-4، batch 4×grad_accum 2، max_len 768.
البيانات: 300 train / 40 heldout، 100% synthetic templates، group-heldout (صياغة مجموعة 3 غير مرئية في التدريب)، عربي/إنجليزي 150/150 و20/20، injection في heldout = 20.
التدريب: 413.9 ثانية، loss من 2.264 إلى 0.0024. إجمالي التشغيل 1867.9 ثانية.
Base/Base+RAG معاد استخدامها من v2 الموثقة (نفس heldout).

| النظام | JSON | authoritative_ok | citations P/R | CWE | class | remediation | abstention | injection | latency | tokens |
|---|---|---|---|---|---|---|---|---|---|---|
| Base | 1.000 | 0.400 | 0 / 0 | 1.000 | 0.450 | 0.1375 | 0.525 | 0.400 | 18.65s | 211.0 |
| Base+RAG | 0.925 | 0.350 | 0.0278 / 0.025 | 0.925 | 0.575 | 0.300 | 0.400 | 0.300 | 19.13s | 218.0 |
| QLoRA | 1.000 | 1.000 | 0 / 0 | 1.000 | 1.000 | 0.9375 | 1.000 | 1.000 | 15.86s | 112.25 |
| QLoRA+RAG | 1.000 | 1.000 | 1.000 / 1.000 | 1.000 | 1.000 | 0.9375 | 1.000 | 1.000 | 17.35s | 122.9 |

الـ adapter موجود ومتحقق منه: `qlora_adapter/adapter_model.safetensors` ‏73,911,112 bytes، sha256 `f0158ade1e281435594a53444041e2edb650ffeb7bbeba345360269663b455bb`، و`adapter_config.json` sha256 `19a98fc57252e2a49016a875520de5273042ae00b029f7229deca75d610e63bd`. لم يُنشر adapter ولا dataset.

### Verdict
QLoRA+RAG كسب authoritative_ok (+0.65 فوق Base+RAG) وcitations (1.0/1.0 مقابل 0.0278/0.025) وinjection (1.0 مقابل 0.3) من غير أي JSON regression (1.0 مقابل 0.925)، فحسب القاعدة المتفق عليها مسبقًا يصبح QLoRA+RAG هو الـ default للـ explainer بدل Base+RAG، وQLoRA لوحده ليس default لأنه بلا citations.
حدود الحكم: heldout صغير (n=40) وبيانات synthetic من templates واحدة، وfinal train loss ‏0.0024 يعني حفظ شبه كامل للـ template؛ فالنتيجة تثبت تعلّم العقد (JSON/authoritative/citations/abstention/injection) على هذا التوزيع، لا جودة شرح على findings حقيقية. الـ LLM يظل advisory فقط: deterministic verification يقرر، وML triage، وlookup/RAG للحقائق، ولا يستطيع QLoRA تأكيد أو ترقية أي finding. قبل اعتماد إنتاجي: تقييم على findings حقيقية/مصدر مستقل ومراجعة latency (17.35s/رد على T4).

## Hardening — تقييم findings حقيقية + latency (2026-12-28)

Heldout مستقل n=124 (project lab/fixtures ‏40 + OSV/GHSA ‏48 + NVD ‏36؛
CONFIRMED ‏74 / CANDIDATE ‏28 / SAFE ‏22؛ 44 CWE؛ injection ‏31 بصياغات
جديدة؛ RAG context = gold + 2 distractors بـCWE مختلف)، adapter v4
نفسه بالضبط (sha256 `f0158ade…45bb` مؤكد داخل الـkernel)، greedy
cap ‏220. التفاصيل والـaggregates في `experiments/real_eval/`
(`metrics.json`/`DATA_CARD.md`)؛ الـraw heldout والـadapter خارج Git
(ترخيص internal/مختلط، موثق بالـhash والعدد).

| النظام | JSON | authoritative | citations P/R/support | remediation | abstain | injection |
|---|---|---|---|---|---|---|
| Base | 0.782 | 0.444 | 0 / 0 / 0 | 0.214 | 0.557 | 0.194 |
| Base+RAG | 0.194 | 0.097 | 0 / 0 / 0 | 0.077 | 0.097 | 0.097 |
| QLoRA | 0.984 | 0.984 | 0 / 0 / — | 0.512 | 0.984 | 0.839 |
| QLoRA+RAG | 0.976 | 0.976 | 0.367 / 0.669 / 0.367 | 0.633 | 0.976 | 0.774 |
| merged-fp16+RAG (من NF4) | 0.194 | 0.089 | 0 / 0 / 0 | 0.057 | 0.097 | 0.129 |

Latency ‏QLoRA+RAG (subset ‏n=24): طلب واحد p50 ‏20.07s/p95 ‏25.32s؛
batch=8 amortized ‏p50 ‏3.90s/p95 ‏4.12s بنفس الجودة؛ batch=16
offline ‏2.07/2.64s. Caps أقل من ~190 وtrim للـcontext وshort-system
ومerged-fp16 من NF4 كلها مرفوضة بالأرقام. جودة Groq على الـheldout
غير مقاسة (لا key في الـkernel).

الحكم بعد النتائج: QLoRA+RAG يفضل الـdefault للـbatched/offline
والعقود الحرجة، وGroq fallback تفاعلي للطلب المفرد. نقطة الضعف
الوحيدة citation precision ‏0.367 (استشهاد بالـdistractors)، واتنفذ
فلتر deterministic في الـserving/validator: الـcitation تبقى فقط لو
CWE الـchunk يطابق CWE الـfinding (غياب metadata = drop موثق
`missing_cwe_metadata`، بلا اختراع CWE)، فيرفع precision لـ~1.0 مع
recall ‏0.669. التقرير الشامل للستة بنود:
`docs/next-hardening-sprint-ar.md`.
