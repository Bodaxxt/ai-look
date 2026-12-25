"""Sprint 4.1 big-data corpus + ML benchmark.

Merges multiple public sources into one harmonized, deduplicated corpus and
benchmarks many classical ML models on identical splits/views.

Sources (raw data stays Git-ignored; only audit/metrics JSON is committed):
- PentesterFlow/OffsecCyber (Apache-2.0 distribution, mixed underlying
  sources) - real class/CWE annotations, original splits preserved.
- aeby/pwn-scenarios (CC-BY-4.0) - real vulnerability class + CWE per record;
  report title is the finding-like text, generic playbook text is templated
  and therefore capped, never counted as unique evidence.
- NVD CVE 2.0 annual feeds 2010-2026 (NVD terms; notice required) - real
  advisory descriptions with CWE assignments; class derived only through the
  explicit CWE_TO_CLASS table below.
- AlicanKiraz0 Fenrir v2.1 + Trendyol instruction datasets (Apache-2.0) -
  NO labels. Used only as weak supervision when the user text explicitly
  names exactly one taxonomy class; flagged weak=True everywhere.

Labels are never invented: unmapped/ambiguous records stay unlabeled and are
excluded from supervised training. ML remains advisory only (see ml_triage).
"""
from __future__ import annotations

import collections
import gzip
import hashlib
import json
import math
import random
import re
import time
from pathlib import Path
from typing import Any, Iterable

from ml_triage import normalize_ml_text

TAXONOMY = [
    "access_control", "auth", "business_logic", "cache_poisoning", "clickjacking",
    "cmdi", "codeinj", "cors", "crypto_weak", "csrf", "deser", "graphql",
    "info_disclosure", "input_validation", "insecure_design", "invalid_report",
    "ldapi", "memory_safety", "misconfig", "oauth", "pathtraver",
    "proto_pollution", "race", "redirect", "resource", "secrets", "smuggling",
    "sqli", "ssrf", "ssti", "supply_chain", "tls_transport", "upload", "xss",
    "xxe",
]

SOURCE_SPECS = {
    "offseccyber": {
        "id": "PentesterFlow/OffsecCyber",
        "revision": "e2aa04114f466659701cf999dfa27a2ebf7054ef",
        "license": "Apache-2.0 distribution; underlying sources mixed, review before redistribution/commercial use",
        "labels": "dataset class/CWE annotations (not authoritative ground truth)",
    },
    "pwn_scenarios": {
        "id": "aeby/pwn-scenarios",
        "revision": "a7f2c45f91c79c0afc61d85367a6799a68196f32",
        "license": "CC-BY-4.0 (data); attribution required",
        "labels": "normalized class + CWE per record; generic playbook text repeats across records",
    },
    "nvd": {
        "id": "NVD CVE 2.0 annual feeds 2010-2026",
        "revision": "feed files pinned by SHA-256 in audit JSON",
        "license": "NVD terms of use; this product uses the NVD API/feeds but is not endorsed or certified by the NVD",
        "labels": "CWE assignments from NVD records; class only via explicit CWE_TO_CLASS mapping",
    },
    "fenrir": {
        "id": "AlicanKiraz0/Cybersecurity-Dataset-Fenrir-v2.1",
        "revision": "fd7967ddda760281a2f01f4367f7b78bd128f3ec",
        "license": "Apache-2.0",
        "labels": "none; weak label only when user text explicitly names exactly one class",
    },
    "trendyol": {
        "id": "Trendyol/Trendyol-Cybersecurity-Instruction-Tuning-Dataset",
        "revision": "357544e7576607d88eaeac9b0adb07e9fd8bb2bb",
        "license": "Apache-2.0",
        "labels": "none; weak label only when user text explicitly names exactly one class",
    },
}

# pwn-scenarios class -> taxonomy. General-process and ambiguous classes are
# deliberately absent (unmapped): CTF/TryHackMe/HackTheBox general process,
# Remote Code Execution (cmdi vs codeinj ambiguous), Subdomain Takeover,
# blockchain/AI classes with no taxonomy equivalent.
PWN_CLASS_MAP = {
    "Reflected Cross-Site Scripting (XSS)": "xss",
    "Stored Cross-Site Scripting (XSS)": "xss",
    "DOM-based Cross-Site Scripting (XSS)": "xss",
    "Broken Access Control / Privilege Escalation": "access_control",
    "Insecure Direct Object Reference (IDOR)": "access_control",
    "Mass Assignment": "access_control",
    "Sensitive Information Disclosure": "info_disclosure",
    "Memory Corruption": "memory_safety",
    "Integer Overflow/Underflow": "memory_safety",
    "Business Logic Flaw": "business_logic",
    "Authentication Bypass": "auth",
    "Account Takeover": "auth",
    "JWT / Token Vulnerabilities": "auth",
    "Multi-Factor Authentication (MFA/2FA) Bypass": "auth",
    "SQL Injection": "sqli",
    "Denial of Service": "resource",
    "Unbounded Consumption": "resource",
    "Cross-Site Request Forgery (CSRF)": "csrf",
    "Path Traversal": "pathtraver",
    "Server-Side Request Forgery (SSRF)": "ssrf",
    "OS Command Injection": "cmdi",
    "Open Redirect": "redirect",
    "HTTP Request Smuggling": "smuggling",
    "Unrestricted File Upload": "upload",
    "Insecure Deserialization": "deser",
    "Race Condition": "race",
    "Cryptographic Issues": "crypto_weak",
    "XML External Entity (XXE) Injection": "xxe",
    "Clickjacking": "clickjacking",
    "Prototype Pollution": "proto_pollution",
    "GraphQL Misconfiguration": "graphql",
    "CORS Misconfiguration": "cors",
    "Server-Side Template Injection (SSTI)": "ssti",
    "OAuth / SSO Misconfiguration": "oauth",
    "Web Cache Poisoning": "cache_poisoning",
    "Hardcoded Secrets / Credential Exposure": "secrets",
}

# Explicit CWE -> taxonomy mapping. Only confident, well-known assignments.
# Anything absent stays unmapped (excluded from class training, still usable
# for the CWE task).
_CWE_GROUPS: dict[str, list[int]] = {
    "xss": [79, 80, 83, 87],
    "sqli": [89, 564],
    "cmdi": [77, 78, 88],
    "codeinj": [94, 95, 96, 470, 913],
    "ssti": [1336, 917],
    "pathtraver": [22, 23, 35, 36, 59, 73, 552],
    "access_control": [264, 269, 276, 284, 285, 566, 639, 668, 706, 732, 766, 862, 863, 915, 923, 1021],
    "auth": [287, 288, 289, 290, 291, 292, 293, 294, 299, 300, 301, 302, 303, 304, 305, 306, 307, 308, 309, 384, 521, 522, 523, 565, 603, 613, 620, 640, 645, 836, 916, 1391, 1392, 1393],
    "info_disclosure": [200, 201, 202, 203, 204, 205, 206, 207, 208, 209, 210, 211, 212, 213, 214, 215, 359, 402, 403, 433, 497, 498, 499, 526, 527, 528, 529, 530, 531, 532, 533, 534, 535, 536, 537, 538, 539, 540, 541, 546, 547, 548, 549, 550, 551, 553, 554, 555, 556, 557, 598, 615, 651, 1230, 1244, 1258, 1295, 1303, 1386],
    "ssrf": [918],
    "csrf": [352],
    "redirect": [601],
    "deser": [502],
    "upload": [434],
    "smuggling": [113, 444],
    "xxe": [611, 776],
    "resource": [399, 400, 401, 404, 459, 770, 789, 920],
    "clickjacking": [1021],
    "proto_pollution": [1321],
    "crypto_weak": [310, 311, 319, 322, 323, 324, 325, 326, 327, 328, 329, 330, 335, 336, 337, 338, 340, 347, 350, 353, 757, 760, 780, 1240, 1241, 1242, 1243],
    "memory_safety": [119, 120, 121, 122, 123, 124, 125, 126, 127, 128, 129, 130, 131, 132, 133, 134, 135, 136, 137, 138, 139, 140, 141, 142, 143, 144, 145, 146, 147, 148, 149, 150, 151, 152, 153, 154, 155, 156, 157, 158, 159, 160, 161, 162, 163, 164, 165, 166, 167, 168, 169, 170, 171, 172, 173, 174, 175, 176, 177, 178, 179, 180, 181, 182, 183, 184, 185, 186, 187, 188, 189, 190, 191, 192, 193, 194, 195, 196, 197, 198, 199, 415, 416, 476, 590, 761, 763, 764, 765, 786, 787, 788, 805, 822, 823, 824, 825, 826, 908, 909, 910, 911, 912],
    "secrets": [259, 321, 798],
    "tls_transport": [295, 296, 297, 298, 757, 780],
    "business_logic": [840, 841, 842, 843, 844, 845, 846, 847, 848, 849, 850, 851, 852, 853, 854, 855, 856, 857, 858, 859, 860, 861],
    "cors": [346, 942],
    "insecure_design": [657],
    "race": [362, 363, 366, 367, 368, 369, 370, 371, 372, 373, 374, 375, 376, 377, 378, 379, 380, 381, 382, 383],
    "input_validation": [20, 74, 75, 76, 81, 82, 84, 85, 86, 91, 92, 93, 97, 98, 99, 100, 101, 102, 103, 104, 105, 106, 107, 108, 109, 110, 111, 112, 114, 115, 116, 117, 118],
    "supply_chain": [494, 506, 829, 830, 831, 832, 833, 834, 835, 836, 837, 838, 839],
    "cache_poisoning": [349, 444],
    "misconfig": [16, 1004, 1022, 1036],
    "ldapi": [90],
}
# Resolve overlaps deterministically: first group wins in declaration order
# except known specific overrides below.
CWE_TO_CLASS: dict[str, str] = {}
for _cls, _ids in _CWE_GROUPS.items():
    for _i in _ids:
        CWE_TO_CLASS.setdefault(f"CWE-{_i}", _cls)
CWE_TO_CLASS.update({
    "CWE-1021": "clickjacking",  # improper restriction of rendered UI layers
    "CWE-444": "smuggling",      # inconsistent interpretation of HTTP requests
    "CWE-757": "tls_transport",  # downgrade to weak/old protocol
    "CWE-780": "tls_transport",  # RSA without OAEP in TLS context kept transport
    "CWE-552": "pathtraver",     # files/directories accessible to external parties
})

# Weak-label patterns for unlabeled instruction data. A record is weak-labeled
# only when exactly one class matches in the USER text. Patterns require an
# explicit class name/phrase, not a vague topic word.
WEAK_PATTERNS: dict[str, str] = {
    "sqli": r"sql injection|\bsqli\b",
    "xss": r"cross[- ]site scripting|\bxss\b",
    "csrf": r"cross[- ]site request forgery|\bcsrf\b",
    "ssrf": r"server[- ]side request forgery|\bssrf\b",
    "cmdi": r"command injection|os command injection",
    "codeinj": r"code injection",
    "pathtraver": r"path traversal|directory traversal",
    "access_control": r"broken access control|insecure direct object|\bidor\b|privilege escalation|authorization bypass",
    "auth": r"authentication bypass|broken authentication|credential stuffing|password spraying",
    "deser": r"insecure deserialization|deserialization attack",
    "upload": r"unrestricted file upload|malicious file upload",
    "xxe": r"xml external entit|\bxxe\b",
    "ssti": r"server[- ]side template injection|\bssti\b",
    "redirect": r"open redirect",
    "info_disclosure": r"information disclosure|sensitive data exposure|data exfiltration",
    "clickjacking": r"clickjacking",
    "proto_pollution": r"prototype pollution",
    "smuggling": r"http request smuggling|request smuggling",
    "race": r"race condition|time[- ]of[- ]check",
    "crypto_weak": r"weak cryptography|broken cryptography|weak hashing|md5|sha-?1 collision",
    "secrets": r"hardcoded (secret|credential|password|api key)|exposed api key|leaked secret",
    "tls_transport": r"tls downgrade|ssl stripping|certificate validation|man[- ]in[- ]the[- ]middle",
    "cors": r"cors misconfiguration|cross[- ]origin resource sharing",
    "cache_poisoning": r"cache poisoning",
    "business_logic": r"business logic (flaw|vulnerability|attack)",
    "resource": r"denial of service|\bddos\b|resource exhaustion",
    "memory_safety": r"buffer overflow|use[- ]after[- ]free|heap overflow|stack overflow vulnerability",
    "supply_chain": r"supply chain attack|dependency confusion|typosquatting",
    "oauth": r"oauth (misconfiguration|vulnerability|attack)|sso bypass",
    "graphql": r"graphql (injection|misconfiguration|vulnerability)",
    "ldapi": r"ldap injection",
    "misconfig": r"security misconfiguration|misconfigured (server|bucket|database)",
}
_WEAK_COMPILED = {k: re.compile(v, re.IGNORECASE) for k, v in WEAK_PATTERNS.items()}


def weak_label(user_text: str) -> str | None:
    """Return a class only if exactly one explicit pattern matches."""
    matched = [cls for cls, pat in _WEAK_COMPILED.items() if pat.search(user_text or "")]
    return matched[0] if len(matched) == 1 else None


def template_hash(text: str) -> str:
    """Hash with volatile tokens masked: catches templated near-duplicates."""
    lowered = normalize_ml_text(text or "").lower()
    lowered = re.sub(r"https?://\S+", " url ", lowered)
    lowered = re.sub(r"\b[0-9a-f]{16,}\b", " hex ", lowered)
    lowered = re.sub(r"\b\d+(?:\.\d+)*\b", " num ", lowered)
    lowered = re.sub(r"[^a-z0-9 ]+", " ", lowered)
    lowered = re.sub(r"\s+", " ", lowered).strip()
    return hashlib.sha256(lowered.encode()).hexdigest()


def exact_hash(text: str) -> str:
    return hashlib.sha256(re.sub(r"\s+", " ", (text or "").strip().lower()).encode()).hexdigest()


def split_for_group(group: str) -> str:
    """Deterministic 90/5/5 split by group key (CVE/report/template)."""
    bucket = int(hashlib.sha256(group.encode()).hexdigest()[:8], 16) % 100
    if bucket < 90:
        return "train"
    if bucket < 95:
        return "valid"
    return "test"


def _record(source, source_id, group, split, class_label, cwe_label,
            text_user, text_both, text_finding, *, weak=False, date=None):
    return {
        "source": source, "source_id": str(source_id), "group": group,
        "split": split, "class": class_label, "cwe": cwe_label,
        "text_user": text_user or "", "text_both": text_both or "",
        "text_finding": text_finding or "", "weak": bool(weak),
        "date": date,
    }


def load_offseccyber(root: Path) -> tuple[list[dict], dict]:
    """Original splits preserved; finding view is a documented proxy."""
    records, stats = [], {"raw": 0, "labeled": 0, "with_cwe": 0}
    cve_split: dict[str, str] = {}
    for split in ("train", "valid", "test"):
        path = root / "offsec" / f"{split}.jsonl"
        if not path.is_file():
            path = root / f"{split}.jsonl"
        for line in path.open(encoding="utf-8"):
            row = json.loads(line)
            meta = row.get("metadata") or {}
            stats["raw"] += 1
            user = "\n".join(m.get("content", "") for m in row.get("messages", []) if m.get("role") == "user")
            assistant = "\n".join(m.get("content", "") for m in row.get("messages", []) if m.get("role") == "assistant")
            cls = meta.get("class") if meta.get("class") in TAXONOMY else None
            cwes = meta.get("official_cwe_ids") or ([meta["cwe"]] if meta.get("cwe") else [])
            cwe = next((c for c in cwes if isinstance(c, str) and c.startswith("CWE-") and c != "CWE-0"), None)
            if cls:
                stats["labeled"] += 1
            if cwe:
                stats["with_cwe"] += 1
            cve_ids = meta.get("cve_ids") or []
            group = cve_ids[0] if cve_ids else f"offsec:{meta.get('dataset_key') or exact_hash(user + assistant)[:16]}"
            for cve in cve_ids:
                cve_split.setdefault(cve, split)
            finding = (user + "\n" + assistant[:700])[:1200]
            records.append(_record(
                "offseccyber", meta.get("dataset_key") or group, group, split,
                cls, cwe, user, user + "\n" + assistant, finding,
                date=meta.get("source_record_published"),
            ))
    stats["cve_split"] = cve_split
    return records, stats


def load_pwn(root: Path, cve_split: dict[str, str]) -> tuple[list[dict], dict]:
    import pyarrow.parquet as pq  # training-only dependency

    table = pq.read_table(root / "pwn" / "train.parquet")
    records = []
    stats = {"raw": table.num_rows, "labeled": 0, "unmapped_class": 0, "with_cwe": 0}
    unmapped = collections.Counter()
    for row in table.to_pylist():
        vuln = row.get("vulnerability") or {}
        raw_class = vuln.get("class")
        cls = PWN_CLASS_MAP.get(raw_class)
        if cls:
            stats["labeled"] += 1
        else:
            stats["unmapped_class"] += 1
            unmapped[str(raw_class)] += 1
        cwe = vuln.get("cwe") if str(vuln.get("cwe", "")).startswith("CWE-") else None
        if cwe:
            stats["with_cwe"] += 1
        scenario = row.get("scenario") or {}
        title = row.get("title") or ""
        summary = scenario.get("summary") or ""
        impact = " ".join(scenario.get("impact") or [])
        remediation = " ".join(scenario.get("remediation") or [])
        source = row.get("source") or {}
        url = source.get("url") or ""
        group = f"pwn:{url or row.get('id')}"
        split = split_for_group(group)
        records.append(_record(
            "pwn_scenarios", row.get("id"), group, split, cls, cwe,
            title, f"{title}\n{summary}\n{impact}\n{remediation}",
            f"{title}\n{summary}"[:1200],
            date=source.get("disclosed_at"),
        ))
    stats["unmapped_classes"] = dict(unmapped.most_common())
    return records, stats


def load_nvd(root: Path, cve_split: dict[str, str]) -> tuple[list[dict], dict]:
    records = []
    stats = {"raw": 0, "rejected": 0, "with_cwe": 0, "labeled": 0, "unmapped_cwe": 0}
    unmapped = collections.Counter()
    seen_cve: set[str] = set()
    for path in sorted((root / "nvd").glob("nvdcve-2.0-*.json.gz")):
        with gzip.open(path, "rt", encoding="utf-8") as handle:
            payload = json.load(handle)
        for item in payload.get("vulnerabilities", []):
            cve = item.get("cve") or {}
            stats["raw"] += 1
            cve_id = cve.get("id")
            if not cve_id or cve_id in seen_cve:
                continue
            seen_cve.add(cve_id)
            if cve.get("vulnStatus") == "Rejected":
                stats["rejected"] += 1
                continue
            description = next(
                (d.get("value", "") for d in cve.get("descriptions", []) if d.get("lang") == "en"),
                "",
            )
            if len(description) < 40:
                continue
            cwes: list[str] = []
            for weakness in cve.get("weaknesses") or []:
                for desc in weakness.get("description") or []:
                    value = desc.get("value", "")
                    if desc.get("lang") == "en" and value.startswith("CWE-") and value not in cwes:
                        cwes.append(value)
            cwe = cwes[0] if cwes else None
            if cwe:
                stats["with_cwe"] += 1
            cls = CWE_TO_CLASS.get(cwe) if cwe else None
            if cls:
                stats["labeled"] += 1
            elif cwe:
                stats["unmapped_cwe"] += 1
                unmapped[cwe] += 1
            # CVE group inherits the OffsecCyber split when present so the
            # same CVE can never train in one source and test in another.
            split = cve_split.get(cve_id) or split_for_group(cve_id)
            records.append(_record(
                "nvd", cve_id, cve_id, split, cls, cwe,
                description, description, description[:1200],
                date=cve.get("published"),
            ))
    stats["unique_cve"] = len(seen_cve)
    stats["top_unmapped_cwe"] = dict(unmapped.most_common(25))
    return records, stats


def load_instruction(root: Path, source: str) -> tuple[list[dict], dict]:
    """Fenrir/Trendyol: weak labels only, exactly-one explicit class match."""
    path = root / source / "data.jsonl"
    records = []
    stats = {"raw": 0, "weak_labeled": 0, "unlabeled": 0, "parse_errors": 0}
    for line in path.open(encoding="utf-8", errors="replace"):
        stats["raw"] += 1
        try:
            row = json.loads(line)
        except json.JSONDecodeError:
            stats["parse_errors"] += 1
            continue
        user = str(row.get("user") or "")
        assistant = str(row.get("assistant") or "")
        if len(user) < 30:
            stats["unlabeled"] += 1
            continue
        cls = weak_label(user)
        if cls:
            stats["weak_labeled"] += 1
        else:
            stats["unlabeled"] += 1
            continue  # unlabeled instruction rows are not supervised data
        group = f"{source}:{exact_hash(user)[:20]}"
        records.append(_record(
            source, group, group, split_for_group(group), cls, None,
            user, user + "\n" + assistant[:3000], user[:1200], weak=True,
        ))
    return records, stats


def deduplicate(records: list[dict], *, template_cap: int = 2) -> tuple[list[dict], dict]:
    """Exact + template-cluster dedup. Source priority keeps real labels first."""
    priority = {"offseccyber": 0, "pwn_scenarios": 1, "nvd": 2, "fenrir": 3, "trendyol": 4}
    ordered = sorted(records, key=lambda r: (priority.get(r["source"], 9), r["source_id"]))
    seen_exact: set[str] = set()
    template_counts: collections.Counter = collections.Counter()
    kept, dropped_exact, dropped_template = [], 0, 0
    for record in ordered:
        key = exact_hash(record["text_finding"])
        if key in seen_exact:
            dropped_exact += 1
            continue
        tkey = (template_hash(record["text_finding"]), record["class"])
        if template_counts[tkey] >= template_cap:
            dropped_template += 1
            continue
        seen_exact.add(key)
        template_counts[tkey] += 1
        kept.append(record)
    return kept, {"dropped_exact_duplicate": dropped_exact,
                  "dropped_template_cluster": dropped_template, "kept": len(kept)}


def build_corpus(root: str | Path) -> tuple[list[dict], dict]:
    root = Path(root)
    audit: dict[str, Any] = {"sources": SOURCE_SPECS, "stages": {}}
    offsec, offsec_stats = load_offseccyber(root)
    cve_split = offsec_stats.pop("cve_split")
    audit["stages"]["offseccyber"] = offsec_stats
    pwn, pwn_stats = load_pwn(root, cve_split)
    audit["stages"]["pwn_scenarios"] = pwn_stats
    nvd, nvd_stats = load_nvd(root, cve_split)
    audit["stages"]["nvd"] = nvd_stats
    fenrir, fenrir_stats = load_instruction(root, "fenrir")
    audit["stages"]["fenrir"] = fenrir_stats
    trendyol, trendyol_stats = load_instruction(root, "trendyol")
    audit["stages"]["trendyol"] = trendyol_stats

    all_records = offsec + pwn + nvd + fenrir + trendyol
    audit["stages"]["pre_dedup_total"] = len(all_records)
    audit["stages"]["pre_dedup_labeled"] = sum(bool(r["class"]) for r in all_records)
    kept, dedup_stats = deduplicate(all_records)
    audit["stages"]["dedup"] = dedup_stats
    labeled = [r for r in kept if r["class"]]
    audit["stages"]["post_dedup_labeled"] = len(labeled)
    audit["stages"]["by_source_split"] = {
        source: dict(collections.Counter(r["split"] for r in labeled if r["source"] == source))
        for source in SOURCE_SPECS
    }
    audit["stages"]["by_class"] = dict(collections.Counter(r["class"] for r in labeled).most_common())
    audit["stages"]["weak_labeled_kept"] = sum(r["weak"] for r in labeled)
    # Leakage checks on the final corpus.
    group_splits: dict[str, set[str]] = collections.defaultdict(set)
    for record in labeled:
        group_splits[record["group"]].add(record["split"])
    audit["leakage"] = {
        "groups_in_multiple_splits": sum(len(v) > 1 for v in group_splits.values()),
        "exact_finding_hash_across_splits": _cross_split_hash_overlap(labeled),
    }
    return labeled, audit


def _cross_split_hash_overlap(records: list[dict]) -> int:
    by_split: dict[str, set[str]] = collections.defaultdict(set)
    for record in records:
        by_split[record["split"]].add(exact_hash(record["text_finding"]))
    overlap = 0
    for left, right in (("train", "valid"), ("train", "test"), ("valid", "test")):
        overlap += len(by_split[left] & by_split[right])
    return overlap


def cap_per_class(records: list[dict], cap: int, *, seed: int = 4101) -> list[dict]:
    """Deterministic per-class cap (train only; valid/test untouched)."""
    rng = random.Random(seed)
    by_class: dict[str, list[dict]] = collections.defaultdict(list)
    for record in records:
        by_class[record["class"]].append(record)
    kept = []
    for cls, rows in by_class.items():
        rows = sorted(rows, key=lambda r: (r["source"], r["source_id"]))
        rng.shuffle(rows)
        kept.extend(rows[:cap])
    return kept


# --------------------------------------------------------------------------
# Benchmark
# --------------------------------------------------------------------------

def _summary(metrics: dict) -> dict:
    keys = ("records", "accuracy", "macro_f1", "weighted_f1", "top3_accuracy",
            "top5_accuracy", "ece_10bin", "brier_multiclass", "log_loss")
    return {k: metrics[k] for k in keys if k in metrics}


def _probabilities(clf, matrix):
    import numpy as np
    if hasattr(clf, "predict_proba"):
        return np.asarray(clf.predict_proba(matrix), dtype=float)
    if hasattr(clf, "decision_function"):
        logits = np.asarray(clf.decision_function(matrix), dtype=float)
        if logits.ndim == 1:
            logits = np.vstack([-logits, logits]).T
        logits = logits - logits.max(axis=1, keepdims=True)
        exp = np.exp(logits)
        return exp / exp.sum(axis=1, keepdims=True)
    return None


def _fit_eval(clf, x_train, y_train, x_valid, y_valid, *, sample_cap=None, seed=4101):
    """Fit and evaluate on validation; returns (clf, summary, full_metrics)."""
    import numpy as np
    from ml_training import _metrics

    started = time.time()
    if sample_cap and len(y_train) > sample_cap:
        rng = np.random.RandomState(seed)
        # Stratified-ish sample: proportional per class with a floor.
        by_class: dict[str, list[int]] = collections.defaultdict(list)
        for i, label in enumerate(y_train):
            by_class[label].append(i)
        chosen: list[int] = []
        for label, idx in by_class.items():
            take = max(50, int(sample_cap * len(idx) / len(y_train)))
            chosen.extend(rng.choice(idx, size=min(take, len(idx)), replace=False).tolist())
        rng.shuffle(chosen)
        clf.fit(x_train[chosen], [y_train[i] for i in chosen])
        fit_records = len(chosen)
    else:
        clf.fit(x_train, y_train)
        fit_records = len(y_train)
    fit_seconds = time.time() - started
    started = time.time()
    probabilities = _probabilities(clf, x_valid)
    predictions = clf.predict(x_valid)
    predict_seconds = time.time() - started
    labels = [str(x) for x in clf.classes_]
    unseen = sorted(set(y_valid) - set(labels))
    if unseen and probabilities is not None:
        import numpy as np
        probabilities = np.hstack([probabilities, np.zeros((len(y_valid), len(unseen)))])
        labels = labels + unseen
    full = _metrics(y_valid, predictions, probabilities, labels)
    summary = _summary(full)
    summary.update({
        "fit_seconds": round(fit_seconds, 3),
        "fit_records": fit_records,
        "predict_seconds_valid": round(predict_seconds, 3),
        "latency_ms_per_doc": round(1000 * predict_seconds / max(1, len(y_valid)), 4),
    })
    return clf, summary, full


def _vectorizers():
    from sklearn.feature_extraction.text import TfidfVectorizer
    from sklearn.pipeline import FeatureUnion
    word = TfidfVectorizer(lowercase=True, ngram_range=(1, 2), min_df=2,
                           max_features=12000, sublinear_tf=True)
    char = TfidfVectorizer(lowercase=True, analyzer="char_wb", ngram_range=(3, 5),
                           min_df=5, max_features=8000, sublinear_tf=True)
    return {"word": word, "char": char,
            "union": FeatureUnion([("word", word), ("char", char)])}


def _linear_models():
    from sklearn.linear_model import (
        LogisticRegression, PassiveAggressiveClassifier, RidgeClassifier,
        SGDClassifier,
    )
    from sklearn.naive_bayes import ComplementNB, MultinomialNB
    from sklearn.svm import LinearSVC
    return {
        "complement_nb": ComplementNB(alpha=0.1),
        "multinomial_nb": MultinomialNB(alpha=0.1),
        "logistic_regression": LogisticRegression(C=4, max_iter=100, tol=2e-3, class_weight="balanced"),
        "linear_svc": LinearSVC(C=0.5, class_weight="balanced", dual=False, max_iter=1000, tol=1e-3),
        "sgd_log_loss": SGDClassifier(loss="log_loss", alpha=1e-5, max_iter=30, tol=1e-4, n_jobs=2, random_state=4101, class_weight="balanced"),
        "sgd_hinge": SGDClassifier(loss="hinge", alpha=1e-5, max_iter=30, tol=1e-4, n_jobs=2, random_state=4101, class_weight="balanced"),
        "ridge": RidgeClassifier(alpha=1.0, class_weight="balanced"),
        "passive_aggressive": PassiveAggressiveClassifier(C=0.5, max_iter=30, tol=1e-4, n_jobs=2, random_state=4101, class_weight="balanced"),
    }



class _LabelEncoded:
    """Wrap a classifier that needs integer labels (MLP early-stopping, XGBoost)."""

    def __init__(self, estimator):
        self.estimator = estimator

    def fit(self, x, y):
        self.classes_ = sorted(set(y))
        index = {label: i for i, label in enumerate(self.classes_)}
        self.estimator.fit(x, [index[label] for label in y])
        return self

    def predict(self, x):
        return [self.classes_[i] for i in self.estimator.predict(x)]

    def predict_proba(self, x):
        return self.estimator.predict_proba(x)


def _make_model(name: str, params: dict | None = None):
    clf = _linear_models()[name]
    if params:
        clf.set_params(**params)
    return clf


def _dense_models():
    from sklearn.ensemble import (
        ExtraTreesClassifier, HistGradientBoostingClassifier, RandomForestClassifier,
    )
    from sklearn.linear_model import LogisticRegression
    from sklearn.neighbors import KNeighborsClassifier
    from sklearn.neural_network import MLPClassifier
    models = {
        "svd128_logreg": LogisticRegression(C=4, max_iter=200, class_weight="balanced"),
        "svd128_knn15": KNeighborsClassifier(n_neighbors=15, n_jobs=2),
        "svd128_mlp": _LabelEncoded(MLPClassifier(hidden_layer_sizes=(256,), max_iter=25, early_stopping=False, random_state=4101)),
        "svd128_random_forest": RandomForestClassifier(n_estimators=80, min_samples_leaf=2, n_jobs=2, random_state=4101, class_weight="balanced_subsample"),
        "svd128_extra_trees": ExtraTreesClassifier(n_estimators=80, min_samples_leaf=2, n_jobs=2, random_state=4101, class_weight="balanced"),
        "svd128_hist_gradient_boosting": HistGradientBoostingClassifier(max_iter=120, learning_rate=0.08, random_state=4101),
    }
    try:
        from lightgbm import LGBMClassifier
        models["svd128_lightgbm"] = LGBMClassifier(n_estimators=250, learning_rate=0.06, num_leaves=63, n_jobs=2, random_state=4101, verbose=-1)
    except ImportError:
        pass
    try:
        from xgboost import XGBClassifier
        models["svd128_xgboost"] = _LabelEncoded(XGBClassifier(n_estimators=200, learning_rate=0.08, max_depth=6, n_jobs=2, random_state=4101, tree_method="hist"))
    except ImportError:
        pass
    return models


def config_train_records(records: list[dict], config: str) -> list[dict]:
    train = [r for r in records if r["split"] == "train"]
    if config == "offseccyber_only":
        return [r for r in train if r["source"] == "offseccyber"]
    if config == "pwn_only":
        return [r for r in train if r["source"] == "pwn_scenarios"]
    if config == "nvd_only_capped":
        return cap_per_class([r for r in train if r["source"] == "nvd"], 6000)
    if config == "weak_only":
        return [r for r in train if r["weak"]]
    if config == "merged_all":
        return train
    if config == "merged_balanced":
        return cap_per_class(train, 8000)
    if config in ("merged_curated", "merged_curated_weak"):
        keep = [r for r in train if r["source"] in ("offseccyber", "pwn_scenarios")]
        keep += cap_per_class([r for r in train if r["source"] == "nvd"], 6000)
        if config == "merged_curated_weak":
            keep += [r for r in train if r["weak"]]
        return keep
    raise ValueError(config)


CONFIGS = ["offseccyber_only", "pwn_only", "nvd_only_capped", "weak_only",
           "merged_all", "merged_balanced", "merged_curated", "merged_curated_weak"]


def _texts(records, view):
    return [normalize_ml_text(r[f"text_{view}"]) for r in records]


def _rules_eval(records, view):
    from ml_training import _RULES, _metrics
    predictions = []
    for record in records:
        lowered = record[f"text_{view}"].lower()
        predictions.append(next((label for label, pattern in _RULES if re.search(pattern, lowered)), "xss"))
    return _summary(_metrics([r["class"] for r in records], predictions,
                              labels=sorted({r["class"] for r in records})))


def run_big_benchmark(data_root: str | Path, checkpoint_path: str | Path,
                      *, shipped_model: str | Path = "models/ml_triage.json") -> dict:
    """Full Sprint 4.1 benchmark. Selection on validation only; test touched
    once at the end for the winner and the shipped Sprint 4 artifact."""
    import numpy as np
    from sklearn.decomposition import TruncatedSVD
    from sklearn.pipeline import Pipeline
    from ml_training import _export_linear, _fit_temperature, _metrics

    root = Path(data_root)
    corpus_path = root / "corpus_labeled.jsonl"
    if corpus_path.is_file():
        records = [json.loads(line) for line in corpus_path.open(encoding="utf-8")]
        audit_path = root / "corpus_audit.json"
        audit = json.loads(audit_path.read_text()) if audit_path.is_file() else {}
    else:
        records, audit = build_corpus(root)
    valid = [r for r in records if r["split"] == "valid"]
    test = [r for r in records if r["split"] == "test"]
    report: dict[str, Any] = {
        "corpus_audit": audit,
        "split_sizes": dict(collections.Counter(r["split"] for r in records)),
        "valid_by_source": dict(collections.Counter(r["source"] for r in valid)),
        "test_by_source": dict(collections.Counter(r["source"] for r in test)),
        "selection_rule": "validation macro-F1 on finding view, tie-break top-3, ECE, latency; shipped artifact must be exportable linear JSON",
    }

    def checkpoint():
        path = Path(checkpoint_path)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(report, indent=1, ensure_ascii=False), encoding="utf-8")
        print(f"[sprint4.1] checkpoint -> {path}", flush=True)

    checkpoint_file = Path(checkpoint_path)
    if checkpoint_file.is_file():
        try:
            previous_all = json.loads(checkpoint_file.read_text(encoding="utf-8"))
            for section in ("model_zoo_curated_finding_word_valid",
                            "vectorizer_comparison_valid",
                            "hyperparameter_tuning_valid",
                            "config_comparison_valid",
                            "text_view_comparison_valid",
                            "source_held_out_test", "cwe_task_valid",
                            "svd128_explained_variance"):
                if section in previous_all:
                    report[section] = previous_all[section]
        except (json.JSONDecodeError, OSError):
            pass
    resumed_zoo = None
    if checkpoint_file.is_file():
        try:
            previous = json.loads(checkpoint_file.read_text(encoding="utf-8"))
            zoo_prev = previous.get("model_zoo_curated_finding_word_valid") or {}
            if "linear_svc" in zoo_prev and "soft_voting_complement_nb+logistic_regression+sgd_log_loss" in zoo_prev:
                resumed_zoo = zoo_prev
                report["svd128_explained_variance"] = previous.get("svd128_explained_variance")
                print("[sprint4.1] resuming from checkpoint zoo results", flush=True)
        except (json.JSONDecodeError, OSError):
            resumed_zoo = None

    curated = config_train_records(records, "merged_curated")
    report["curated_train_records"] = len(curated)
    report["curated_train_by_source"] = dict(collections.Counter(r["source"] for r in curated))
    y_curated = [r["class"] for r in curated]
    y_valid = [r["class"] for r in valid]

    if resumed_zoo is not None:
        zoo = resumed_zoo
        errored = [n for n, v in zoo.items() if isinstance(v, dict) and "error" in v]
        if errored:
            print(f"[sprint4.1] refitting errored dense models: {errored}", flush=True)
            vec_tmp = _vectorizers()["word"]
            x_tmp = vec_tmp.fit_transform(_texts(curated, "finding"))
            x_tmp_valid = vec_tmp.transform(_texts(valid, "finding"))
            svd_tmp = TruncatedSVD(n_components=128, random_state=4101)
            dense_tmp = svd_tmp.fit_transform(x_tmp)
            dense_tmp_valid = svd_tmp.transform(x_tmp_valid)
            for name in errored:
                clf = _dense_models()[name]
                try:
                    clf, summary, _ = _fit_eval(clf, dense_tmp, y_curated, dense_tmp_valid, y_valid, sample_cap=80000)
                    zoo[name] = summary
                except Exception as exc:
                    zoo[name] = {"error": f"{type(exc).__name__}: {exc}"}
                report["model_zoo_curated_finding_word_valid"] = zoo
                checkpoint()
        report["model_zoo_curated_finding_word_valid"] = zoo
        checkpoint()
    else:
        # --- Model zoo on merged_curated, finding view, word TF-IDF ---
        print("[sprint4.1] model zoo (curated, finding, word)", flush=True)
        vec = _vectorizers()["word"]
        x_train = vec.fit_transform(_texts(curated, "finding"))
        x_valid = vec.transform(_texts(valid, "finding"))
        zoo: dict[str, Any] = {"rules_baseline": _rules_eval(valid, "finding")}
        fitted: dict[str, Any] = {}
        for name, clf in _linear_models().items():
            print(f"[sprint4.1]  {name}", flush=True)
            clf, summary, _ = _fit_eval(clf, x_train, y_curated, x_valid, y_valid)
            zoo[name] = summary
            fitted[name] = clf
            report["model_zoo_curated_finding_word_valid"] = zoo
            checkpoint()

        # Dense SVD models (sample-capped for trees/MLP/kNN, documented).
        print("[sprint4.1] dense SVD models", flush=True)
        svd = TruncatedSVD(n_components=128, random_state=4101)
        dense_train = svd.fit_transform(x_train)
        dense_valid = svd.transform(x_valid)
        report["svd128_explained_variance"] = round(float(svd.explained_variance_ratio_.sum()), 6)
        for name, clf in _dense_models().items():
            print(f"[sprint4.1]  {name}", flush=True)
            cap = None if name == "svd128_logreg" else 80000
            try:
                clf, summary, _ = _fit_eval(clf, dense_train, y_curated, dense_valid, y_valid, sample_cap=cap)
                zoo[name] = summary
            except Exception as exc:  # documented failure, not a silent skip
                zoo[name] = {"error": f"{type(exc).__name__}: {exc}"}
            report["model_zoo_curated_finding_word_valid"] = zoo
            checkpoint()

        # Soft-voting ensemble of probability linear models.
        proba_names = [n for n in ("complement_nb", "logistic_regression", "sgd_log_loss") if n in fitted]
        if len(proba_names) >= 2:
            labels = [str(x) for x in fitted[proba_names[0]].classes_]
            averaged = np.mean([_probabilities(fitted[n], x_valid) for n in proba_names], axis=0)
            predictions = [labels[i] for i in averaged.argmax(axis=1)]
            zoo["soft_voting_" + "+".join(proba_names)] = _summary(
                _metrics(y_valid, predictions, averaged, labels))
            report["model_zoo_curated_finding_word_valid"] = zoo
            checkpoint()

    # --- Vectorizer comparison for top linear models ---
    linear_ranked = sorted(
        (n for n in _linear_models() if "macro_f1" in zoo.get(n, {})),
        key=lambda n: zoo[n]["macro_f1"], reverse=True)
    print(f"[sprint4.1] vectorizer comparison for {linear_ranked[:3]}", flush=True)
    vec_results: dict[str, Any] = {}
    if checkpoint_file.is_file():
        try:
            vec_results = json.loads(checkpoint_file.read_text(encoding="utf-8")).get("vectorizer_comparison_valid") or {}
        except (json.JSONDecodeError, OSError):
            vec_results = {}
    for kind in ("char", "union"):
        if kind == "union":
            # Measured: union matrix + PA fit OOM-killed at 6 GiB shared
            # memory on this box; documented as not run.
            for name in linear_ranked[:3]:
                vec_results.setdefault(f"union:{name}", {
                    "error": "not run: OOM-killed (6 GiB shared memory) fitting union TF-IDF"})
            report["vectorizer_comparison_valid"] = vec_results
            checkpoint()
            continue
        if all(f"{kind}:{n}" in vec_results for n in linear_ranked[:3]):
            continue
        vectorizer = _vectorizers()[kind]
        x_tr = vectorizer.fit_transform(_texts(curated, "finding"))
        x_va = vectorizer.transform(_texts(valid, "finding"))
        for name in linear_ranked[:3]:
            if name == "linear_svc":
                # Measured: char/union LinearSVC did not finish within
                # 8 minutes on this 1.5-CPU box (word SVC: 155s); documented
                # as not run instead of blocking the whole benchmark.
                vec_results[f"{kind}:{name}"] = {
                    "error": "not run: exceeded 8-minute budget on 1.5 CPU; word LinearSVC fit was 155s"}
                report["vectorizer_comparison_valid"] = vec_results
                checkpoint()
                continue
            if f"{kind}:{name}" in vec_results:
                continue
            clf = _linear_models()[name]
            clf, summary, _ = _fit_eval(clf, x_tr, y_curated, x_va, y_valid)
            vec_results[f"{kind}:{name}"] = summary
            print(f"[sprint4.1]  {kind}:{name} macroF1={summary['macro_f1']}", flush=True)
            report["vectorizer_comparison_valid"] = vec_results
            checkpoint()

    # --- Small hyperparameter tuning on validation (word, curated) ---
    print("[sprint4.1] hyperparameter tuning", flush=True)
    if resumed_zoo is not None:
        vec = _vectorizers()["word"]
        x_train = vec.fit_transform(_texts(curated, "finding"))
        x_valid = vec.transform(_texts(valid, "finding"))
    from sklearn.linear_model import LogisticRegression, RidgeClassifier, SGDClassifier
    from sklearn.naive_bayes import ComplementNB
    from sklearn.svm import LinearSVC
    tuning_grid = {
        "complement_nb_alpha=0.05": ComplementNB(alpha=0.05),
        "complement_nb_alpha=0.5": ComplementNB(alpha=0.5),
        "sgd_log_alpha=1e-6": SGDClassifier(loss="log_loss", alpha=1e-6, max_iter=30, tol=1e-4, n_jobs=2, random_state=4101, class_weight="balanced"),
        "sgd_log_alpha=1e-4": SGDClassifier(loss="log_loss", alpha=1e-4, max_iter=30, tol=1e-4, n_jobs=2, random_state=4101, class_weight="balanced"),
        "ridge_alpha=0.1": RidgeClassifier(alpha=0.1, class_weight="balanced"),
        "logreg_C=1": LogisticRegression(C=1, max_iter=100, tol=2e-3, class_weight="balanced"),
        "logreg_C=10": LogisticRegression(C=10, max_iter=100, tol=2e-3, class_weight="balanced"),
        "linear_svc_C=0.1": LinearSVC(C=0.1, class_weight="balanced", dual=False, max_iter=1000, tol=1e-3),
    }
    tuning: dict[str, Any] = {}
    if checkpoint_file.is_file():
        try:
            tuning = json.loads(checkpoint_file.read_text(encoding="utf-8")).get("hyperparameter_tuning_valid") or {}
        except (json.JSONDecodeError, OSError):
            tuning = {}
    for name, clf in tuning_grid.items():
        if name in tuning:
            continue
        clf, summary, _ = _fit_eval(clf, x_train, y_curated, x_valid, y_valid)
        tuning[name] = summary
        print(f"[sprint4.1]  tune {name} macroF1={summary['macro_f1']}", flush=True)
        report["hyperparameter_tuning_valid"] = tuning
        checkpoint()

    # Winner among exportable linear models (word/char/union + tuned variants
    # are represented by their base type; final refit uses zoo hyperparams
    # unless a tuned variant of the same type clearly wins).
    candidates = {n: zoo[n] for n in linear_ranked}
    for key, summary in vec_results.items():
        if "macro_f1" in summary:
            candidates[key] = summary
    tuned_variants = {
        "sgd_log_alpha=1e-6": ("sgd_log_loss", {"alpha": 1e-6}),
        "sgd_log_alpha=1e-4": ("sgd_log_loss", {"alpha": 1e-4}),
        "logreg_C=1": ("logistic_regression", {"C": 1}),
        "logreg_C=10": ("logistic_regression", {"C": 10}),
        "linear_svc_C=0.1": ("linear_svc", {"C": 0.1}),
        "complement_nb_alpha=0.05": ("complement_nb", {"alpha": 0.05}),
        "complement_nb_alpha=0.5": ("complement_nb", {"alpha": 0.5}),
        "ridge_alpha=0.1": ("ridge", {"alpha": 0.1}),
    }
    for tune_name, (base_name, params) in tuned_variants.items():
        if tune_name in tuning and "macro_f1" in tuning[tune_name]:
            candidates[f"word:{base_name}@{tune_name}"] = tuning[tune_name]
    winner_key = max(candidates, key=lambda n: (candidates[n]["macro_f1"], candidates[n].get("top3_accuracy", 0)))
    winner_kind = winner_key.split(":")[0] if ":" in winner_key else "word"
    winner_name = winner_key.split(":")[-1].split("@")[0]
    winner_params = {}
    if "@" in winner_key:
        winner_params = tuned_variants[winner_key.split("@", 1)[1]][1]
    report["winner"] = {"key": winner_key, "vectorizer": winner_kind,
                        "model": winner_name, "params": winner_params,
                        "valid": candidates[winner_key]}
    checkpoint()
    print(f"[sprint4.1] winner {winner_key}", flush=True)

    # --- Config comparison with fast strong models (SGD log + ComplementNB) ---
    print("[sprint4.1] config comparison", flush=True)
    config_results: dict[str, Any] = {}
    if checkpoint_file.is_file():
        try:
            config_results = json.loads(checkpoint_file.read_text(encoding="utf-8")).get("config_comparison_valid") or {}
        except (json.JSONDecodeError, OSError):
            config_results = {}
    for config in CONFIGS:
        if config in config_results:
            continue
        train_records = config_train_records(records, config)
        y_train = [r["class"] for r in train_records]
        vectorizer = _vectorizers()["word"]
        x_tr = vectorizer.fit_transform(_texts(train_records, "finding"))
        x_va = vectorizer.transform(_texts(valid, "finding"))
        entry: dict[str, Any] = {"train_records": len(train_records),
                                 "train_by_source": dict(collections.Counter(r["source"] for r in train_records))}
        for name in ("sgd_log_loss", "complement_nb"):
            clf = _linear_models()[name]
            clf, summary, _ = _fit_eval(clf, x_tr, y_train, x_va, y_valid)
            entry[name] = summary
        # Per-source validation for SGD model.
        sgd = _linear_models()["sgd_log_loss"].fit(x_tr, y_train)
        entry["sgd_per_source_valid"] = {}
        for source in sorted({r["source"] for r in valid}):
            subset = [r for r in valid if r["source"] == source]
            probs = _probabilities(sgd, vectorizer.transform(_texts(subset, "finding")))
            labels = [str(x) for x in sgd.classes_]
            unseen = sorted({r["class"] for r in subset} - set(labels))
            if unseen:
                probs = np.hstack([probs, np.zeros((len(subset), len(unseen)))])
                labels = labels + unseen
            entry["sgd_per_source_valid"][source] = _summary(_metrics(
                [r["class"] for r in subset], sgd.predict(vectorizer.transform(_texts(subset, "finding"))),
                probs, labels))
        config_results[config] = entry
        print(f"[sprint4.1]  {config} n={len(train_records)} sgd macroF1={entry['sgd_log_loss']['macro_f1']}", flush=True)
        report["config_comparison_valid"] = config_results
        checkpoint()

    # --- Text-view comparison (winner model type, curated) ---
    print("[sprint4.1] text-view comparison", flush=True)
    view_results: dict[str, Any] = {}
    for view in ("user", "finding", "both"):
        vectorizer = _vectorizers()[winner_kind]
        x_tr = vectorizer.fit_transform(_texts(curated, view))
        x_va = vectorizer.transform(_texts(valid, view))
        clf = _make_model(winner_name, winner_params)
        clf, summary, _ = _fit_eval(clf, x_tr, y_curated, x_va, y_valid)
        view_results[view] = summary
        print(f"[sprint4.1]  view {view} macroF1={summary['macro_f1']}", flush=True)
    report["text_view_comparison_valid"] = view_results
    checkpoint()

    # --- Source-held-out evaluation (SGD log, finding view) ---
    print("[sprint4.1] source-held-out", flush=True)
    heldout: dict[str, Any] = {}
    for held_source in ("pwn_scenarios", "nvd", "offseccyber"):
        train_records = [r for r in curated if r["source"] != held_source]
        subset = [r for r in test if r["source"] == held_source]
        if held_source == "nvd":
            subset = subset[:6000]
        vectorizer = _vectorizers()["word"]
        x_tr = vectorizer.fit_transform(_texts(train_records, "finding"))
        clf = _linear_models()["sgd_log_loss"].fit(x_tr, [r["class"] for r in train_records])
        x_te = vectorizer.transform(_texts(subset, "finding"))
        probs = _probabilities(clf, x_te)
        labels = [str(x) for x in clf.classes_]
        unseen = sorted({r["class"] for r in subset} - set(labels))
        if unseen:
            probs = np.hstack([probs, np.zeros((len(subset), len(unseen)))])
            labels = labels + unseen
        heldout[held_source] = {
            "train_records": len(train_records), "test_records": len(subset),
            **_summary(_metrics([r["class"] for r in subset], clf.predict(x_te), probs, labels)),
        }
        print(f"[sprint4.1]  held-out {held_source} macroF1={heldout[held_source]['macro_f1']}", flush=True)
    report["source_held_out_test"] = heldout
    checkpoint()

    # --- CWE task: offsec-only vs curated, SGD log + ComplementNB ---
    print("[sprint4.1] CWE task", flush=True)
    cwe_counts = collections.Counter(r["cwe"] for r in curated if r["cwe"])
    allowed_cwe = {c for c, n in cwe_counts.items() if n >= 500}
    cwe_results: dict[str, Any] = {"labels": sorted(allowed_cwe), "label_count": len(allowed_cwe)}
    for config in ("offseccyber_only", "merged_curated"):
        train_records = [r for r in config_train_records(records, config) if r["cwe"] in allowed_cwe]
        valid_cwe = [r for r in valid if r["cwe"] in allowed_cwe]
        vectorizer = _vectorizers()["word"]
        x_tr = vectorizer.fit_transform(_texts(train_records, "finding"))
        x_va = vectorizer.transform(_texts(valid_cwe, "finding"))
        entry = {"train_records": len(train_records), "valid_records": len(valid_cwe)}
        for name in ("sgd_log_loss", "complement_nb"):
            clf = _linear_models()[name]
            clf, summary, _ = _fit_eval(clf, x_tr, [r["cwe"] for r in train_records],
                                        x_va, [r["cwe"] for r in valid_cwe])
            entry[name] = summary
        cwe_results[config] = entry
        print(f"[sprint4.1]  CWE {config} sgd macroF1={entry['sgd_log_loss']['macro_f1']}", flush=True)
    report["cwe_task_valid"] = cwe_results
    checkpoint()

    # --- Final winner refit (train+valid, best config) + test evaluation ---
    # Best config by SGD valid macro-F1 among merged configs.
    merged_configs = [c for c in CONFIGS if c.startswith("merged")]
    best_config = max(merged_configs, key=lambda c: config_results[c]["sgd_log_loss"]["macro_f1"])
    report["best_config"] = best_config
    final_train = config_train_records(records, best_config)
    # Temperature from a train-only winner model on validation.
    vectorizer = _vectorizers()[winner_kind]
    x_tr = vectorizer.fit_transform(_texts(final_train, "finding"))
    x_va = vectorizer.transform(_texts(valid, "finding"))
    temp_clf = _make_model(winner_name, winner_params).fit(x_tr, [r["class"] for r in final_train])
    logits = (temp_clf.decision_function(x_va) if hasattr(temp_clf, "decision_function")
              else np.log(np.maximum(temp_clf.predict_proba(x_va), 1e-12)))
    temperature = _fit_temperature(np.asarray(logits, dtype=float), y_valid,
                                   [str(x) for x in temp_clf.classes_])
    # Refit on train+valid with the same vectorizer vocabulary (valid was not
    # in vocabulary fitting; documented, matches Sprint 4 protocol).
    from scipy.sparse import vstack as sparse_vstack
    x_all = sparse_vstack([x_tr, x_va])
    y_all = [r["class"] for r in final_train] + y_valid
    final_clf = _make_model(winner_name, winner_params).fit(x_all, y_all)
    pipeline = Pipeline([("tf", vectorizer), ("clf", final_clf)])
    exported = _export_linear(pipeline, top_per_label=600, temperature=temperature)
    report["final_model"] = {
        "config": best_config, "vectorizer": winner_kind, "model": winner_name,
        "train_records": len(y_all), "temperature": round(float(temperature), 6),
        "exported_features": len(exported["features"]),
        "exported_json_bytes_estimate": len(json.dumps(exported, separators=(",", ":"))),
    }
    # Test evaluation of exported JSON via the runtime model class.
    from ml_triage import LinearTextModel, MLTriage
    exported_model = LinearTextModel.from_dict(exported)
    test_results: dict[str, Any] = {}
    for view in ("finding", "both", "user"):
        ranked = [exported_model.predict_proba(r[f"text_{view}"]) for r in test]
        labels = list(exported_model.labels)
        probs = [[dict(item).get(label, 0.0) for label in labels] for item in ranked]
        test_results[f"exported_{view}"] = _summary(_metrics(
            [r["class"] for r in test], [item[0][0] for item in ranked], probs, labels))
    test_results["exported_finding_per_source"] = {}
    for source in sorted({r["source"] for r in test}):
        subset = [r for r in test if r["source"] == source]
        ranked = [exported_model.predict_proba(r["text_finding"]) for r in subset]
        labels = list(exported_model.labels)
        probs = [[dict(item).get(label, 0.0) for label in labels] for item in ranked]
        test_results["exported_finding_per_source"][source] = _summary(_metrics(
            [r["class"] for r in subset], [item[0][0] for item in ranked], probs, labels))
    # Shipped Sprint 4 artifact on the same test sets.
    shipped_path = Path(shipped_model)
    if shipped_path.is_file():
        shipped = MLTriage.from_path(shipped_path)
        for view in ("finding", "both", "user"):
            ranked = [shipped.class_model.predict_proba(r[f"text_{view}"]) for r in test]
            labels = list(shipped.class_model.labels)
            probs = [[dict(item).get(label, 0.0) for label in labels] for item in ranked]
            test_results[f"shipped_sprint4_{view}"] = _summary(_metrics(
                [r["class"] for r in test], [item[0][0] for item in ranked], probs, labels))
        test_results["shipped_sprint4_finding_per_source"] = {}
        for source in sorted({r["source"] for r in test}):
            subset = [r for r in test if r["source"] == source]
            ranked = [shipped.class_model.predict_proba(r["text_finding"]) for r in subset]
            labels = list(shipped.class_model.labels)
            probs = [[dict(item).get(label, 0.0) for label in labels] for item in ranked]
            test_results["shipped_sprint4_finding_per_source"][source] = _summary(_metrics(
                [r["class"] for r in subset], [item[0][0] for item in ranked], probs, labels))
    report["test_results"] = test_results
    # Full per-class for exported finding test.
    ranked = [exported_model.predict_proba(r["text_finding"]) for r in test]
    labels = list(exported_model.labels)
    probs = [[dict(item).get(label, 0.0) for label in labels] for item in ranked]
    full_test = _metrics([r["class"] for r in test], [item[0][0] for item in ranked], probs, labels)
    report["test_exported_finding_per_class"] = full_test["per_class"]
    report["test_exported_finding_top_confusions"] = full_test["top_confusions"]
    checkpoint()
    print("[sprint4.1] benchmark complete", flush=True)
    return report


# --------------------------------------------------------------------------
# Download (pinned revisions + SHA-256) and final artifact export
# --------------------------------------------------------------------------

PINNED_FILES = {
    "offsec/train.jsonl": (
        "https://huggingface.co/datasets/PentesterFlow/OffsecCyber/resolve/"
        "e2aa04114f466659701cf999dfa27a2ebf7054ef/train.jsonl",
        "d6971b0d5eb9d17a69314ad4c3040441da0dff10104406f26d402cda66f5269c"),
    "offsec/valid.jsonl": (
        "https://huggingface.co/datasets/PentesterFlow/OffsecCyber/resolve/"
        "e2aa04114f466659701cf999dfa27a2ebf7054ef/valid.jsonl",
        "ed1f6bdb95e3121c381d7388a577b0d9dce8b11d056c51a933cdce98083fbd66"),
    "offsec/test.jsonl": (
        "https://huggingface.co/datasets/PentesterFlow/OffsecCyber/resolve/"
        "e2aa04114f466659701cf999dfa27a2ebf7054ef/test.jsonl",
        "994d921d52080aa44dede5b8c96b165d47e9d2704420f5aa4281f23cb11bbcb8"),
    "pwn/train.parquet": (
        "https://huggingface.co/datasets/aeby/pwn-scenarios/resolve/"
        "a7f2c45f91c79c0afc61d85367a6799a68196f32/data/train.parquet",
        "e87b78adc9935bab4a2973fa67341036ee3fdb22120441e014a23fa9094cadd9"),
    "fenrir/data.jsonl": (
        "https://huggingface.co/datasets/AlicanKiraz0/Cybersecurity-Dataset-Fenrir-v2.1/resolve/"
        "fd7967ddda760281a2f01f4367f7b78bd128f3ec/220426-CyberSec-Dataset_escaped.jsonl",
        "791361709322a72e479c3c3aaec9538458128f8593572db65e6e61096b4cbc58"),
    "trendyol/data.jsonl": (
        "https://huggingface.co/datasets/Trendyol/Trendyol-Cybersecurity-Instruction-Tuning-Dataset/resolve/"
        "357544e7576607d88eaeac9b0adb07e9fd8bb2bb/CyberSec-Dataset_escaped.jsonl",
        "2b08b09c41da22c94507ae7a2e9cbbe6d653e8b0c798ef817e96539b18c78268"),
}


def download_sources(root: str | Path, *, nvd_years=range(2010, 2027)) -> dict:
    """Download pinned HF files (SHA-256 verified) and NVD annual feeds.

    NVD feeds are living files; their hashes are recorded in the returned
    audit instead of pinned, so a feed refresh is visible, not silent.
    """
    import urllib.request
    from ml_training import sha256_file

    root = Path(root)
    result: dict[str, Any] = {"pinned": {}, "nvd": {}}
    for relative, (url, expected) in PINNED_FILES.items():
        destination = root / relative
        destination.parent.mkdir(parents=True, exist_ok=True)
        if not destination.is_file() or sha256_file(destination) != expected:
            request = urllib.request.Request(url, headers={"User-Agent": "ai-look-sprint4.1"})
            with urllib.request.urlopen(request, timeout=300) as response, destination.open("wb") as handle:
                while chunk := response.read(1024 * 1024):
                    handle.write(chunk)
        actual = sha256_file(destination)
        if actual != expected:
            raise ValueError(f"SHA-256 mismatch for {relative}: {actual} != {expected}")
        result["pinned"][relative] = {"bytes": destination.stat().st_size, "sha256": actual}
    for year in nvd_years:
        name = f"nvdcve-2.0-{year}.json.gz"
        destination = root / "nvd" / name
        destination.parent.mkdir(parents=True, exist_ok=True)
        if not destination.is_file():
            url = f"https://nvd.nist.gov/feeds/json/cve/2.0/{name}"
            request = urllib.request.Request(url, headers={"User-Agent": "ai-look-sprint4.1"})
            with urllib.request.urlopen(request, timeout=300) as response, destination.open("wb") as handle:
                while chunk := response.read(1024 * 1024):
                    handle.write(chunk)
        result["nvd"][name] = {"bytes": destination.stat().st_size,
                               "sha256": sha256_file(destination)}
    return result


def export_winner_artifact(data_root: str | Path, metrics_path: str | Path,
                           output_path: str | Path,
                           *, shipped_model: str | Path = "models/ml_triage.json") -> dict:
    """Refit the benchmark winner on train+valid and export bounded JSON.

    The false-positive lab model is carried over unchanged from the shipped
    Sprint 4 artifact (still experimental). The CWE model is retrained on the
    curated corpus. Safety contract is identical to Sprint 4.
    """
    import numpy as np
    from datetime import datetime, timezone
    from scipy.sparse import vstack as sparse_vstack
    from sklearn.pipeline import Pipeline
    from ml_training import _export_linear, _fit_temperature, _train_fp_model, sha256_file

    root = Path(data_root)
    metrics = json.loads(Path(metrics_path).read_text(encoding="utf-8"))
    winner = metrics["winner"]
    best_config = metrics["best_config"]
    records = [json.loads(line) for line in (root / "corpus_labeled.jsonl").open(encoding="utf-8")]
    valid = [r for r in records if r["split"] == "valid"]
    final_train = config_train_records(records, best_config)

    vectorizer = _vectorizers()[winner["vectorizer"]]
    x_tr = vectorizer.fit_transform(_texts(final_train, "finding"))
    x_va = vectorizer.transform(_texts(valid, "finding"))
    temp_clf = _make_model(winner["model"], winner.get("params")).fit(x_tr, [r["class"] for r in final_train])
    logits = (temp_clf.decision_function(x_va) if hasattr(temp_clf, "decision_function")
              else np.log(np.maximum(temp_clf.predict_proba(x_va), 1e-12)))
    temperature = _fit_temperature(np.asarray(logits, dtype=float),
                                   [r["class"] for r in valid],
                                   [str(x) for x in temp_clf.classes_])
    x_all = sparse_vstack([x_tr, x_va])
    y_all = [r["class"] for r in final_train] + [r["class"] for r in valid]
    final_clf = _make_model(winner["model"], winner.get("params")).fit(x_all, y_all)
    class_export = _export_linear(Pipeline([("tf", vectorizer), ("clf", final_clf)]),
                                  top_per_label=600, temperature=temperature)

    # CWE model on curated corpus (labels with >=500 curated-train support).
    curated = config_train_records(records, "merged_curated")
    cwe_counts = collections.Counter(r["cwe"] for r in curated if r["cwe"])
    allowed = {c for c, n in cwe_counts.items() if n >= 500}
    cwe_train = [r for r in curated if r["cwe"] in allowed]
    cwe_valid = [r for r in valid if r["cwe"] in allowed]
    cwe_vec = _vectorizers()["word"]
    cx_tr = cwe_vec.fit_transform(_texts(cwe_train, "finding"))
    cx_va = cwe_vec.transform(_texts(cwe_valid, "finding"))
    cwe_temp_clf = _linear_models()["sgd_log_loss"].fit(cx_tr, [r["cwe"] for r in cwe_train])
    cwe_logits = np.log(np.maximum(cwe_temp_clf.predict_proba(cx_va), 1e-12))
    cwe_temperature = _fit_temperature(cwe_logits, [r["cwe"] for r in cwe_valid],
                                       [str(x) for x in cwe_temp_clf.classes_])
    cwe_final = _linear_models()["sgd_log_loss"].fit(
        sparse_vstack([cx_tr, cx_va]),
        [r["cwe"] for r in cwe_train] + [r["cwe"] for r in cwe_valid])
    cwe_export = _export_linear(Pipeline([("tf", cwe_vec), ("clf", cwe_final)]),
                                top_per_label=400, temperature=cwe_temperature)

    shipped = Path(shipped_model)
    if shipped.is_file():
        fp_artifact = json.loads(shipped.read_text(encoding="utf-8"))["false_positive_model"]
    else:
        fp_artifact, _ = _train_fp_model()

    artifact = {
        "schema_version": 1,
        "model_version": "merged-corpus-tfidf-classical-v2",
        "created_at": datetime.now(timezone.utc).isoformat(),
        "dataset": {
            "sources": SOURCE_SPECS,
            "config": best_config,
            "text_view": "finding",
            "train_records": len(y_all),
            "cwe_train_records": len(cwe_train) + len(cwe_valid),
            "winner": winner,
            "attribution": "pwn-scenarios CC-BY-4.0; NVD notice: this product uses the NVD feeds but is not endorsed or certified by the NVD",
        },
        "class_model": class_export,
        "cwe_model": cwe_export,
        "false_positive_model": fp_artifact,
        "safety": {
            "advisory_only": True,
            "can_confirm_or_discard": False,
            "can_change_authoritative_fields": False,
            "priority_adjustment_bounds": [-5, 5],
            "confirmed_findings_never_demoted": True,
        },
    }
    output = Path(output_path)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(artifact, separators=(",", ":"), ensure_ascii=False), encoding="utf-8")
    return {"path": str(output), "bytes": output.stat().st_size,
            "sha256": sha256_file(output), "model_version": artifact["model_version"],
            "class_features": len(class_export["features"]),
            "cwe_features": len(cwe_export["features"])}
