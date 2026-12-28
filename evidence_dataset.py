"""Scanner Evidence Dataset (hardening item 4).

Builds a labelled candidate/FP dataset ONLY from authorized local labs and
fixtures already in this repository, plus systematic documented variants of
those fixture patterns. No external target is scanned; DAST runs only against
the loopback lab in lab.py. Raw rows are written outside Git (private dir)
with a manifest + SHA-256; only aggregate metrics/docs are committed.

Ground truth is the twin label (vulnerable vs safe) authored with each case.
Scanner outcome is captured by actually running SAST/SCA adapters and the
loopback DAST lab. ML here is advisory FP-risk / candidate prioritization
only: it never confirms, discards, or demotes a deterministic finding.

Honesty note: variants are template expansions of fixture patterns. Metrics
measure separability on this synthetic distribution, NOT real-world FP rates.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import re
import statistics
import sys
import tempfile
import time
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable, Optional

REPO_ROOT = Path(__file__).resolve().parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from adapters.adapter1.deps import DependencyAdapter, LocalAdvisoryProvider  # noqa: E402
from adapters.adapter1.sast import SASTAdapter  # noqa: E402
from ml_triage import MLTriage, false_positive_features, finding_text  # noqa: E402

SCHEMA_VERSION = 1
DEFAULT_PRIVATE_DIR = Path(r"E:\ai-look-hardening-private\evidence-dataset")

# --------------------------------------------------------------------------
# Sanitization: evidence stored in raw rows is redacted + normalized.
# --------------------------------------------------------------------------
_SECRET_RE = re.compile(
    r"(?i)\b\w*(password|passwd|pwd|api[_-]?key|secret|token|private[_-]?key|access[_-]?key)\w*"
    r"(\s*[:=]\s*)(['\"]).*?\3"
)
_BEARER_RE = re.compile(r"(?i)(bearer\s+)[A-Za-z0-9._~+/=-]{8,}")
_LOOPBACK_RE = re.compile(r"127\.0\.0\.1:\d+")


def sanitize_evidence(text: str, *, limit: int = 600) -> str:
    text = _SECRET_RE.sub(r"\1\2\3<redacted>\3", str(text))
    text = _BEARER_RE.sub(r"\1<redacted>", text)
    text = _LOOPBACK_RE.sub("127.0.0.1:<port>", text)
    return text[:limit]


# --------------------------------------------------------------------------
# Case definition
# --------------------------------------------------------------------------
@dataclass
class Case:
    case_id: str
    source_group: str          # sast_variants | sca_variants | code_lab_fixture | dast_lab
    family: str                # sqli | cmdi | ... (group-split key component)
    template_id: str           # variants of one template share a split group
    twin_id: str               # vulnerable/safe twins share a split group
    variant: int
    ground_truth: str          # "vulnerable" | "safe"
    expected_type: str
    code: str = ""
    manifest_name: str = ""
    manifest_text: str = ""
    notes: str = ""

    @property
    def group(self) -> str:
        return f"{self.source_group}:{self.family}:{self.template_id}"


# Systematic SAST variant templates. {v}=variable, {f}=function, {n}=number.
# kind: vuln_tainted (scanner should confirm), vuln_dynamic (candidate),
# safe_nearmiss (safe but scanner likely flags -> FP candidate/confirmed),
# safe_clean (safe, scanner should stay silent).
SAST_TEMPLATES: list[dict[str, str]] = [
    # --- SQL injection (CWE-89), pattern from tests/fixtures/code_lab ---
    dict(family="sqli", template="sqli_tainted_fstring", kind="vuln_tainted",
         expected="SAST-SQL-INJECTION",
         code="def {f}(cursor):\n    {v} = input('id: ')\n    cursor.execute(f\"SELECT * FROM t{n} WHERE id = {{{v}}}\")\n"),
    dict(family="sqli", template="sqli_dynamic_param", kind="vuln_dynamic",
         expected="SAST-SQL-INJECTION",
         code="def {f}(cursor, {v}):\n    cursor.execute('SELECT * FROM t{n} WHERE name = ' + {v})\n"),
    dict(family="sqli", template="sqli_allowlisted_table", kind="safe_nearmiss",
         expected="SAST-SQL-INJECTION",
         code="TABLES{n} = {{'a': 'users', 'b': 'orders'}}\n"
              "def {f}(cursor, key):\n    table = TABLES{n}[key]\n"
              "    cursor.execute(f'SELECT * FROM {{table}}')\n"),
    dict(family="sqli", template="sqli_parameterized", kind="safe_clean",
         expected="SAST-SQL-INJECTION",
         code="def {f}(cursor):\n    {v} = int(input('id: '))\n"
              "    cursor.execute('SELECT * FROM t{n} WHERE id = ?', ({v},))\n"),
    # --- Command injection (CWE-78) ---
    dict(family="cmdi", template="cmdi_os_system_input", kind="vuln_tainted",
         expected="SAST-COMMAND-INJECTION",
         code="import os\ndef {f}():\n    {v} = input('cmd: ')\n    os.system({v})\n"),
    dict(family="cmdi", template="cmdi_shell_true_param", kind="vuln_dynamic",
         expected="SAST-COMMAND-INJECTION",
         code="import subprocess\ndef {f}({v}):\n"
              "    subprocess.run('ping ' + {v}, shell=True)\n"),
    dict(family="cmdi", template="cmdi_constant_fstring", kind="safe_nearmiss",
         expected="SAST-COMMAND-INJECTION",
         code="import os\nHOST{n} = 'localhost'\ndef {f}():\n"
              "    os.system(f'ping -c 1 {{HOST{n}}}')\n"),
    dict(family="cmdi", template="cmdi_argv_list", kind="safe_clean",
         expected="SAST-COMMAND-INJECTION",
         code="import subprocess\ndef {f}():\n"
              "    subprocess.run(['echo', 'hello{n}'], shell=False, check=False)\n"),
    # --- Code injection (CWE-95) ---
    dict(family="codeinj", template="eval_input", kind="vuln_tainted",
         expected="SAST-CODE-INJECTION",
         code="def {f}():\n    {v} = input('expr: ')\n    return eval({v})\n"),
    dict(family="codeinj", template="eval_param", kind="vuln_dynamic",
         expected="SAST-CODE-INJECTION",
         code="def {f}({v}):\n    return eval({v} + ' + 1')\n"),
    dict(family="codeinj", template="eval_allowlisted_expr", kind="safe_nearmiss",
         expected="SAST-CODE-INJECTION",
         code="EXPRS{n} = {{'a': '1', 'b': '2'}}\ndef {f}(key):\n"
              "    return eval(f'{{EXPRS{n}[key]}} + 1')\n"),
    dict(family="codeinj", template="literal_eval_clean", kind="safe_clean",
         expected="SAST-CODE-INJECTION",
         code="import ast\ndef {f}():\n    {v} = input('expr: ')\n"
              "    return ast.literal_eval({v})\n"),
    # --- Unsafe deserialization (CWE-502) ---
    dict(family="deser", template="pickle_input", kind="vuln_tainted",
         expected="SAST-UNSAFE-DESERIALIZATION",
         code="import pickle\ndef {f}():\n    {v} = input('payload: ')\n"
              "    return pickle.loads({v})\n"),
    dict(family="deser", template="yaml_load_input", kind="vuln_tainted",
         expected="SAST-UNSAFE-DESERIALIZATION",
         code="import yaml\ndef {f}():\n    {v} = input('doc: ')\n"
              "    return yaml.load({v})\n"),
    dict(family="deser", template="pickle_own_constant", kind="safe_nearmiss",
         expected="SAST-UNSAFE-DESERIALIZATION",
         code="import pickle\nBLOB{n} = pickle.dumps({{'k': {n}}})\ndef {f}():\n"
              "    return pickle.loads(BLOB{n})\n"),
    dict(family="deser", template="yaml_safe_load", kind="safe_clean",
         expected="SAST-UNSAFE-DESERIALIZATION",
         code="import yaml\ndef {f}():\n    {v} = input('doc: ')\n"
              "    return yaml.safe_load({v})\n"),
    # --- Path traversal (CWE-22) ---
    dict(family="pathtraver", template="open_input", kind="vuln_tainted",
         expected="SAST-PATH-TRAVERSAL",
         code="def {f}():\n    {v} = input('file: ')\n    return open({v}).read()\n"),
    dict(family="pathtraver", template="open_param", kind="vuln_dynamic",
         expected="SAST-PATH-TRAVERSAL",
         code="def {f}({v}):\n    return open('/data/' + {v}).read()\n"),
    dict(family="pathtraver", template="open_allowlisted_name", kind="safe_nearmiss",
         expected="SAST-PATH-TRAVERSAL",
         code="FILES{n} = {{'a': 'a.txt', 'b': 'b.txt'}}\n"
              "def {f}(key):\n    return open(f'/data/{{FILES{n}[key]}}').read()\n"),
    dict(family="pathtraver", template="open_constant", kind="safe_clean",
         expected="SAST-PATH-TRAVERSAL",
         code="def {f}():\n    return open('README{n}.md', encoding='utf-8').read()\n"),
    # --- SSRF (CWE-918) ---
    dict(family="ssrf", template="requests_get_input", kind="vuln_tainted",
         expected="SAST-SSRF",
         code="import requests\ndef {f}():\n    {v} = input('url: ')\n"
              "    return requests.get({v}, timeout=5)\n"),
    dict(family="ssrf", template="requests_get_validated", kind="safe_nearmiss",
         expected="SAST-SSRF",
         code="import requests\nfrom urllib.parse import urlparse\n"
              "def {f}():\n    {v} = input('url: ')\n"
              "    host = urlparse({v}).hostname\n"
              "    if host not in {{'example.test'}}:\n        raise ValueError('blocked')\n"
              "    return requests.get({v}, timeout=5)\n"),
    dict(family="ssrf", template="requests_get_constant", kind="safe_clean",
         expected="SAST-SSRF",
         code="import requests\ndef {f}():\n"
              "    return requests.get('https://example.test/h{n}', timeout=5)\n"),
    # --- Hardcoded secret (CWE-798); values are generated fakes ---
    dict(family="secrets", template="hardcoded_fake_secret", kind="vuln_tainted",
         expected="SAST-HARDCODED-SECRET",
         code="API_KEY_{n} = 'sk-fixture{n:04d}-not-a-real-secret'\n"),
    dict(family="secrets", template="fixture_labelled_secret", kind="safe_nearmiss",
         expected="SAST-HARDCODED-SECRET",
         code="# test fixture only, never a real credential\n"
              "TEST_API_KEY_{n} = 'fixture-only-value-{n:04d}'\n"),
    dict(family="secrets", template="secret_from_env", kind="safe_clean",
         expected="SAST-HARDCODED-SECRET",
         code="import os\ndef {f}():\n    return os.getenv('API_KEY_{n}', '')\n"),
    # --- Weak hash (CWE-327) ---
    dict(family="crypto_weak", template="md5_password", kind="vuln_dynamic",
         expected="SAST-WEAK-HASH",
         code="import hashlib\ndef {f}({v}):\n"
              "    return hashlib.md5({v}.encode()).hexdigest()\n"),
    dict(family="crypto_weak", template="md5_checksum", kind="safe_nearmiss",
         expected="SAST-WEAK-HASH",
         code="import hashlib\ndef {f}(data):\n"
              "    # non-security file checksum / cache key only\n"
              "    return hashlib.md5(data).hexdigest()\n"),
    dict(family="crypto_weak", template="sha256_clean", kind="safe_clean",
         expected="SAST-WEAK-HASH",
         code="import hashlib\ndef {f}(data):\n"
              "    return hashlib.sha256(data).hexdigest()\n"),
    dict(family="crypto_weak", template="md5_not_for_security", kind="safe_clean",
         expected="SAST-WEAK-HASH",
         code="import hashlib\ndef {f}(data):\n"
              "    return hashlib.md5(data, usedforsecurity=False).hexdigest()\n"),
]

_VAR_NAMES = ["value", "user_input", "raw", "item", "name", "data_in", "entry", "field"]
_FUNC_NAMES = ["handler", "process", "run_case", "endpoint", "worker", "action", "serve", "task"]


def sast_variant_cases(variants: int = 8) -> list[Case]:
    cases: list[Case] = []
    for tpl in SAST_TEMPLATES:
        for i in range(variants):
            code = tpl["code"].format(
                v=_VAR_NAMES[i % len(_VAR_NAMES)],
                f=_FUNC_NAMES[i % len(_FUNC_NAMES)],
                n=i,
            )
            cases.append(Case(
                case_id=f"sast-{tpl['template']}-{i}",
                source_group="sast_variants",
                family=tpl["family"],
                template_id=tpl["template"],
                twin_id=f"{tpl['family']}-twin",
                variant=i,
                ground_truth="vulnerable" if tpl["kind"].startswith("vuln") else "safe",
                expected_type=tpl["expected"],
                code=code,
                notes=f"kind={tpl['kind']}; systematic variant of code_lab fixture pattern",
            ))
    return cases


def sca_variant_cases() -> list[Case]:
    """Manifest twins against the checked-in synthetic advisory fixture."""
    cases: list[Case] = []
    pypi_specs = [
        ("0.9.0", "vulnerable"), ("1.0.0", "vulnerable"), ("1.0.9", "vulnerable"),
        ("1.1.0", "safe"), ("1.2.0", "safe"), ("2.0.0", "safe"),
    ]
    for i, (ver, truth) in enumerate(pypi_specs):
        cases.append(Case(
            case_id=f"sca-pypi-{ver}", source_group="sca_variants", family="supply_chain",
            template_id="sca_pypi_fixture", twin_id="sca-pypi-twin", variant=i,
            ground_truth=truth, expected_type="SCA-VULNERABLE-DEPENDENCY",
            manifest_name="requirements.txt",
            manifest_text=f"fixture-vulnerable-package=={ver}\nfixture-safe-package==2.0.0\n",
            notes="synthetic advisory TEST-ADVISORY-0001 affected <1.1.0",
        ))
    npm_specs = [
        ("1.2.3", "vulnerable"), ("1.2.0", "vulnerable"), ("1.0.0", "vulnerable"),
        ("1.2.4", "safe"), ("1.3.0", "safe"), ("2.0.0", "safe"),
    ]
    for i, (ver, truth) in enumerate(npm_specs):
        cases.append(Case(
            case_id=f"sca-npm-{ver}", source_group="sca_variants", family="supply_chain",
            template_id="sca_npm_fixture", twin_id="sca-npm-twin", variant=i,
            ground_truth=truth, expected_type="SCA-VULNERABLE-DEPENDENCY",
            manifest_name="package.json",
            manifest_text=json.dumps({"dependencies": {"fixture-npm-package": ver}}),
            notes="synthetic advisory TEST-ADVISORY-0002 affected <1.2.4",
        ))
    # Range specifiers: scanner behaviour on non-exact pins is part of evidence.
    for i, spec in enumerate([">=1.0.0", ">=1.1.0", "<1.1.0", "*"]):
        cases.append(Case(
            case_id=f"sca-pypi-range-{i}", source_group="sca_variants", family="supply_chain",
            template_id="sca_pypi_range", twin_id="sca-pypi-twin", variant=i,
            ground_truth="vulnerable" if spec in (">=1.0.0", "<1.1.0", "*") else "safe",
            expected_type="SCA-VULNERABLE-DEPENDENCY",
            manifest_name="requirements.txt",
            manifest_text=f"fixture-vulnerable-package{spec}\n",
            notes=f"range specifier {spec}; truth = range admits an affected version",
        ))
    return cases


# --------------------------------------------------------------------------
# Running scanners and building rows
# --------------------------------------------------------------------------
def _finding_features(finding: Any, triage: Optional[MLTriage]) -> dict[str, float]:
    ml_conf, ml_class = 0.0, None
    if triage is not None:
        pred = triage.predict_text(finding_text(finding))
        ml_conf, ml_class = pred["ml_confidence"], pred["ml_class"]
    feats = false_positive_features(finding, ml_conf, ml_class)
    status = str(getattr(getattr(finding, "status", ""), "value",
                         getattr(finding, "status", "")))
    feats["is_open"] = 1.0 if status == "OPEN" else 0.0
    feats["evidence_lines"] = float(len(getattr(finding, "evidence", []) or []))
    return {k: round(float(v), 6) for k, v in feats.items()}


def context_features(code: str) -> dict[str, float]:
    """Generic code-context signals (not labels): allowlists, validation
    checks, constant assignments, fixture/checksum comments, input sources.
    Extractable from real SAST context; absent context -> all zero."""
    text = code or ""
    return {
        "ctx_allowlist_dict": 1.0 if re.search(r"^\w+\s*=\s*\{", text, re.M) else 0.0,
        "ctx_validation_check": 1.0 if re.search(r"if\s+\w+\s+not in\s", text) else 0.0,
        "ctx_constant_assign": 1.0 if re.search(r"^[A-Z_][A-Z0-9_]*\s*=\s*['\"]", text, re.M) else 0.0,
        "ctx_fixture_comment": 1.0 if re.search(
            r"(?i)#.*(fixture|test only|checksum|non-security|cache key)", text) else 0.0,
        "ctx_input_source": 1.0 if "input(" in text else 0.0,
        "ctx_sanitizer": 1.0 if re.search(
            r"(safe_load|literal_eval|escape|parameteriz|shell=False|usedforsecurity=False)", text) else 0.0,
    }


def _row_from_finding(case: Case, finding: Any, triage: Optional[MLTriage],
                      outcome: str) -> dict[str, Any]:
    status = str(getattr(getattr(finding, "status", ""), "value",
                         getattr(finding, "status", "")))
    severity = str(getattr(getattr(finding, "severity", ""), "value",
                           getattr(finding, "severity", "")))
    return {
        "schema_version": SCHEMA_VERSION,
        "row_id": f"{case.case_id}::{getattr(finding, 'type', '')}",
        "case_id": case.case_id,
        "source_group": case.source_group,
        "family": case.family,
        "template_id": case.template_id,
        "twin_id": case.twin_id,
        "group": case.group,
        "variant": case.variant,
        "ground_truth": case.ground_truth,
        "expected_type": case.expected_type,
        "finding_type": str(getattr(finding, "type", "")),
        "scanner_outcome": outcome,           # confirmed | candidate
        "scanner_status": status,
        "severity": severity,
        "confidence": float(getattr(finding, "confidence", 0.0) or 0.0),
        "cwe_id": getattr(finding, "cwe_id", None),
        "is_fp_candidate": 1 if case.ground_truth == "safe" else 0,
        "features": {**_finding_features(finding, triage),
                     **context_features(case.code)},
        "evidence_sanitized": [sanitize_evidence(e)
                               for e in (getattr(finding, "evidence", []) or [])],
        "notes": case.notes,
    }


def _no_finding_row(case: Case) -> dict[str, Any]:
    return {
        "schema_version": SCHEMA_VERSION,
        "row_id": f"{case.case_id}::none",
        "case_id": case.case_id,
        "source_group": case.source_group,
        "family": case.family,
        "template_id": case.template_id,
        "twin_id": case.twin_id,
        "group": case.group,
        "variant": case.variant,
        "ground_truth": case.ground_truth,
        "expected_type": case.expected_type,
        "finding_type": None,
        "scanner_outcome": "no_finding",
        "scanner_status": None,
        "severity": None,
        "confidence": 0.0,
        "cwe_id": None,
        "is_fp_candidate": None,   # not a candidate; excluded from FP training
        "features": {},
        "evidence_sanitized": [],
        "notes": case.notes,
    }


def run_sast_cases(cases: list[Case], triage: Optional[MLTriage],
                   workdir: Path) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    adapter = SASTAdapter()
    for case in cases:
        path = workdir / f"{case.case_id}.py"
        path.write_text(case.code, encoding="utf-8")
        result = adapter.scan_path(path)
        matched = [f for f in result.findings if f.type == case.expected_type]
        if not matched:
            rows.append(_no_finding_row(case))
        for finding in matched:
            status = str(getattr(finding.status, "value", finding.status))
            outcome = "confirmed" if status in ("CONFIRMED", "REOPENED") else "candidate"
            rows.append(_row_from_finding(case, finding, triage, outcome))
    return rows


def run_sca_cases(cases: list[Case], triage: Optional[MLTriage],
                  workdir: Path) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    advisories = REPO_ROOT / "tests" / "fixtures" / "code_lab" / "advisories.json"
    provider = LocalAdvisoryProvider.from_path(advisories)
    for case in cases:
        case_dir = workdir / case.case_id
        case_dir.mkdir(parents=True, exist_ok=True)
        (case_dir / case.manifest_name).write_text(case.manifest_text, encoding="utf-8")
        result = DependencyAdapter(provider).scan_path(case_dir)
        matched = [f for f in result.findings if f.type == case.expected_type]
        if not matched:
            rows.append(_no_finding_row(case))
        for finding in matched:
            status = str(getattr(finding.status, "value", finding.status))
            outcome = "confirmed" if status in ("CONFIRMED", "REOPENED") else "candidate"
            rows.append(_row_from_finding(case, finding, triage, outcome))
    return rows


def run_code_lab_fixture(triage: Optional[MLTriage]) -> list[dict[str, Any]]:
    """Existing checked-in fixture: vulnerable.py (7 rules) + safe.py + SCA."""
    from code_lab import EXPECTED, fixture_dir
    root = fixture_dir()
    rows: list[dict[str, Any]] = []
    sast = SASTAdapter().scan_path(root)
    for finding in sast.findings:
        truth = "vulnerable" if finding.target == "vulnerable.py" else "safe"
        case = Case(case_id=f"code-lab-{finding.target}", source_group="code_lab_fixture",
                    family="code_lab", template_id=finding.target,
                    twin_id="code-lab-twin", variant=0, ground_truth=truth,
                    expected_type=finding.type,
                    code=(root / finding.target).read_text(encoding="utf-8")
                    if (root / finding.target).exists() else "",
                    notes="checked-in tests/fixtures/code_lab")
        status = str(getattr(finding.status, "value", finding.status))
        outcome = "confirmed" if status in ("CONFIRMED", "REOPENED") else "candidate"
        rows.append(_row_from_finding(case, finding, triage, outcome))
    if not any(f.target == "safe.py" for f in sast.findings):
        rows.append(_no_finding_row(Case(
            case_id="code-lab-safe.py", source_group="code_lab_fixture", family="code_lab",
            template_id="safe.py", twin_id="code-lab-twin", variant=0,
            ground_truth="safe", expected_type="SAST-*",
            notes="checked-in safe twin produced no SAST finding")))
    provider = LocalAdvisoryProvider.from_path(root / "advisories.json")
    sca = DependencyAdapter(provider).scan_path(root)
    for finding in sca.findings:
        case = Case(case_id=f"code-lab-sca-{finding.target}",
                    source_group="code_lab_fixture", family="code_lab",
                    template_id="code_lab_sca", twin_id="code-lab-twin", variant=0,
                    ground_truth="vulnerable", expected_type=finding.type,
                    notes="checked-in synthetic advisories")
        status = str(getattr(finding.status, "value", finding.status))
        outcome = "confirmed" if status in ("CONFIRMED", "REOPENED") else "candidate"
        rows.append(_row_from_finding(case, finding, triage, outcome))
    _ = EXPECTED  # expected set documented in code_lab.py
    return rows


def run_dast_lab(triage: Optional[MLTriage]) -> list[dict[str, Any]]:
    """One loopback lab scan (lab.py). Findings on /vulnerable = TP,
    candidates on /safe = FP candidates. Slow (~15-20s); opt-in."""
    import asyncio
    from lab import run_benchmark
    result = asyncio.run(run_benchmark())
    report = result["report"]
    rows: list[dict[str, Any]] = []

    class _Shim:  # minimal finding-like object for feature extraction
        pass

    def shim(item: dict[str, Any], ftype: str) -> Any:
        obj = _Shim()
        obj.type = ftype
        obj.target = sanitize_evidence(str(item.get("target", "")))
        obj.parameter = item.get("parameter")
        obj.source = item.get("source", "DAST")
        obj.evidence = [sanitize_evidence(str(e)) for e in (item.get("evidence") or [])]
        obj.remediation = item.get("remediation", "")
        obj.status = item.get("status", "OPEN")
        obj.severity = item.get("severity", "HIGH")
        obj.confidence = float(item.get("confidence", 0.5) or 0.5)
        obj.cwe_id = item.get("cwe_id")
        obj.cvss_score = item.get("cvss_score")
        return obj

    for item in report.get("findings", []):
        if str(item.get("observation_status", "PRESENT")) != "PRESENT":
            continue  # NOT_EXECUTED duplicates are not evidence rows
        target = str(item.get("target", ""))
        truth = "vulnerable" if "/vulnerable" in target else "safe"
        family = "sqli" if item.get("type") == "SQL_INJECTION" else "xss"
        case = Case(case_id=f"dast-lab-{family}-finding", source_group="dast_lab",
                    family=family, template_id=f"dast_{family}", twin_id=f"dast-{family}-twin",
                    variant=0, ground_truth=truth, expected_type=str(item.get("type")),
                    notes="loopback lab.py benchmark scan")
        rows.append(_row_from_finding(case, shim(item, str(item.get("type"))),
                                      triage, "confirmed"))
    for item in report.get("candidates", []):
        target = str(item.get("target", ""))
        truth = "vulnerable" if "/vulnerable" in target else "safe"
        family = "xss" if "/xss/" in target else "sqli"
        case = Case(case_id=f"dast-lab-{family}-candidate", source_group="dast_lab",
                    family=family, template_id=f"dast_{family}", twin_id=f"dast-{family}-twin",
                    variant=0, ground_truth=truth,
                    expected_type="XSS" if family == "xss" else "SQL_INJECTION",
                    notes="loopback lab.py benchmark scan; unpromoted candidate")
        rows.append(_row_from_finding(case, shim(item, case.expected_type),
                                      triage, "candidate"))
    return rows


def build_rows(*, variants: int = 8, include_dast: bool = False,
               model_path: Optional[Path] = None) -> list[dict[str, Any]]:
    triage = MLTriage.try_from_path(model_path or (REPO_ROOT / "models" / "ml_triage.json"))
    rows: list[dict[str, Any]] = []
    with tempfile.TemporaryDirectory(prefix="ailook-evidence-") as tmp:
        workdir = Path(tmp)
        rows += run_sast_cases(sast_variant_cases(variants), triage, workdir)
        rows += run_sca_cases(sca_variant_cases(), triage, workdir)
    rows += run_code_lab_fixture(triage)
    if include_dast:
        rows += run_dast_lab(triage)
    return rows


# --------------------------------------------------------------------------
# FP-risk model (stdlib logistic regression) + baselines + evaluation
# --------------------------------------------------------------------------
FEATURE_NAMES = [
    "confidence", "evidence_count", "evidence_chars", "is_confirmed", "is_open",
    "severity", "has_cvss", "has_cwe", "has_parameter", "source_sast",
    "source_sca", "source_dast", "ml_confidence", "class_agreement",
    "class_known", "evidence_lines",
    "ctx_allowlist_dict", "ctx_validation_check", "ctx_constant_assign",
    "ctx_fixture_comment", "ctx_input_source", "ctx_sanitizer",
]


def candidate_rows(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [r for r in rows if r["scanner_outcome"] in ("confirmed", "candidate")
            and r["is_fp_candidate"] is not None]


def _xy(rows: list[dict[str, Any]]) -> tuple[list[list[float]], list[int]]:
    X = [[float(r["features"].get(name, 0.0)) for name in FEATURE_NAMES] for r in rows]
    y = [int(r["is_fp_candidate"]) for r in rows]
    return X, y


class LogisticFP:
    """Advisory FP-risk logistic regression; deterministic full-batch GD."""

    def __init__(self, l2: float = 1.0, lr: float = 0.5, epochs: int = 600):
        self.l2, self.lr, self.epochs = l2, lr, epochs
        self.means: list[float] = []
        self.stds: list[float] = []
        self.weights: list[float] = []
        self.bias = 0.0

    def fit(self, X: list[list[float]], y: list[int]) -> "LogisticFP":
        n, d = len(X), len(X[0]) if X else 0
        self.means = [statistics.fmean(X[i][j] for i in range(n)) for j in range(d)]
        self.stds = []
        for j in range(d):
            sd = statistics.pstdev([X[i][j] for i in range(n)]) if n > 1 else 0.0
            self.stds.append(sd if sd > 1e-9 else 1.0)
        Z = [[(X[i][j] - self.means[j]) / self.stds[j] for j in range(d)] for i in range(n)]
        pos = sum(y)
        self.bias = math.log((pos + 0.5) / (n - pos + 0.5)) if n else 0.0
        self.weights = [0.0] * d
        for _ in range(self.epochs):
            grad_w = [0.0] * d
            grad_b = 0.0
            for i in range(n):
                logit = self.bias + sum(self.weights[j] * Z[i][j] for j in range(d))
                p = 1.0 / (1.0 + math.exp(-max(-30.0, min(30.0, logit))))
                err = p - y[i]
                grad_b += err
                for j in range(d):
                    grad_w[j] += err * Z[i][j]
            for j in range(d):
                grad_w[j] = grad_w[j] / n + self.l2 * self.weights[j] / n
                self.weights[j] -= self.lr * grad_w[j]
            self.bias -= self.lr * grad_b / n
        return self

    def predict_one(self, x: list[float]) -> float:
        logit = self.bias + sum(
            self.weights[j] * (x[j] - self.means[j]) / self.stds[j]
            for j in range(len(x)))
        return 1.0 / (1.0 + math.exp(-max(-30.0, min(30.0, logit))))

    def predict(self, X: list[list[float]]) -> list[float]:
        return [self.predict_one(x) for x in X]


def _auc(scores: list[float], y: list[int]) -> Optional[float]:
    pos = [s for s, t in zip(scores, y) if t == 1]
    neg = [s for s, t in zip(scores, y) if t == 0]
    if not pos or not neg:
        return None
    wins = 0.0
    for p in pos:
        for q in neg:
            wins += 1.0 if p > q else 0.5 if p == q else 0.0
    return wins / (len(pos) * len(neg))


def _metrics(scores: list[float], y: list[int]) -> dict[str, Any]:
    n = len(y)
    if n == 0:
        return {"n": 0}
    eps = 1e-9
    brier = statistics.fmean((s - t) ** 2 for s, t in zip(scores, y))
    logloss = -statistics.fmean(
        t * math.log(max(eps, s)) + (1 - t) * math.log(max(eps, 1 - s))
        for s, t in zip(scores, y))
    acc = statistics.fmean(1.0 if (s >= 0.5) == bool(t) else 0.0
                            for s, t in zip(scores, y))
    # ECE with 10 equal-width bins
    ece = 0.0
    for b in range(10):
        idx = [i for i, s in enumerate(scores) if b / 10 <= s < (b + 1) / 10
               or (b == 9 and s == 1.0)]
        if idx:
            ece += len(idx) / n * abs(
                statistics.fmean(scores[i] for i in idx)
                - statistics.fmean(y[i] for i in idx))
    order = sorted(range(n), key=lambda i: scores[i])  # lowest FP risk first
    out: dict[str, Any] = {
        "n": n, "fp": sum(y), "tp": n - sum(y),
        "auc_fp": round(_auc(scores, y), 4) if _auc(scores, y) is not None else None,
        "brier": round(brier, 4), "log_loss": round(logloss, 4),
        "accuracy_at_0_5": round(acc, 4), "ece_10bin": round(ece, 4),
    }
    total_tp = n - sum(y)
    for k in (10, 20, 50):
        if n >= k:
            top = order[:k]
            tp_top = sum(1 for i in top if y[i] == 0)
            out[f"precision_at_{k}"] = round(tp_top / k, 4)
            out[f"tp_recall_at_{k}"] = round(tp_top / total_tp, 4) if total_tp else None
    return out


def _platt_temperature(logits: list[float], y: list[int]) -> float:
    """Grid-search temperature T minimizing log-loss on train logits."""
    best_t, best_ll = 1.0, float("inf")
    for t in [1.0, 1.5, 2.0, 3.0, 4.0, 6.0, 8.0, 12.0]:
        scores = [1.0 / (1.0 + math.exp(-max(-30.0, min(30.0, z / t)))) for z in logits]
        ll = _metrics(scores, y)["log_loss"]
        if ll < best_ll:
            best_t, best_ll = t, ll
    return best_t


def _logit(p: float) -> float:
    p = min(1 - 1e-9, max(1e-9, p))
    return math.log(p / (1 - p))


def evaluate(rows: list[dict[str, Any]], *, folds: int = 5) -> dict[str, Any]:
    cands = candidate_rows(rows)
    X, y = _xy(cands)
    groups = [r["group"] for r in cands]
    uniq_groups = sorted(set(groups))
    # deterministic group folds: hash group -> fold, twins/templates never split
    fold_of = {g: int(hashlib.sha256(g.encode()).hexdigest(), 16) % folds
               for g in uniq_groups}

    def shipped_scores(subset: list[dict[str, Any]]) -> list[float]:
        triage = MLTriage.try_from_path(REPO_ROOT / "models" / "ml_triage.json")
        if triage is None:
            return [0.5] * len(subset)
        scores = []
        for r in subset:
            feats = r["features"]
            logit = triage.fp_intercept + sum(
                triage.fp_weights.get(k, 0.0) * float(feats.get(k, 0.0))
                for k in triage.fp_weights)
            scores.append(1.0 / (1.0 + math.exp(-max(-30.0, min(30.0, logit)))))
        return scores

    # --- group K-fold (out-of-fold predictions for every candidate) ---
    oof_new = [0.0] * len(cands)
    oof_cal = [0.0] * len(cands)
    for fold in range(folds):
        train_idx = [i for i, g in enumerate(groups) if fold_of[g] != fold]
        test_idx = [i for i, g in enumerate(groups) if fold_of[g] == fold]
        if not train_idx or not test_idx:
            continue
        model = LogisticFP().fit([X[i] for i in train_idx], [y[i] for i in train_idx])
        train_scores = model.predict([X[i] for i in train_idx])
        temp = _platt_temperature([_logit(s) for s in train_scores],
                                  [y[i] for i in train_idx])
        for i in test_idx:
            p = model.predict_one(X[i])
            oof_new[i] = p
            oof_cal[i] = 1.0 / (1.0 + math.exp(-_logit(p) / temp))

    result: dict[str, Any] = {
        "candidates": len(cands),
        "fp_candidates": sum(y),
        "tp_candidates": len(y) - sum(y),
        "groups": len(uniq_groups),
        "group_kfold": {
            "folds": folds,
            "new_logistic": _metrics(oof_new, y),
            "new_logistic_temperature_calibrated": _metrics(oof_cal, y),
            "baseline_shipped_fp_model": _metrics(shipped_scores(cands), y),
            "baseline_confidence_only": _metrics(
                [1.0 - r["confidence"] for r in cands], y),
            "baseline_status_only": _metrics(
                [0.9 if r["scanner_status"] == "OPEN" else 0.1 for r in cands], y),
        },
        "source_heldout": {},
        "family_heldout": {},
    }

    # --- source-heldout: train on all other sources, test on held source ---
    for source in sorted(set(r["source_group"] for r in cands)):
        test_idx = [i for i, r in enumerate(cands) if r["source_group"] == source]
        train_idx = [i for i, r in enumerate(cands) if r["source_group"] != source]
        if not train_idx or len(set(y[i] for i in test_idx)) < 2:
            result["source_heldout"][source] = {
                "n": len(test_idx), "fp": sum(y[i] for i in test_idx),
                "note": "single-class or no train data; AUC undefined"}
            continue
        model = LogisticFP().fit([X[i] for i in train_idx], [y[i] for i in train_idx])
        scores = model.predict([X[i] for i in test_idx])
        result["source_heldout"][source] = {
            "new_logistic": _metrics(scores, [y[i] for i in test_idx]),
            "baseline_shipped_fp_model": _metrics(
                shipped_scores([cands[i] for i in test_idx]),
                [y[i] for i in test_idx]),
        }

    # --- family-heldout (SAST families only; harder generalization check) ---
    for family in sorted(set(r["family"] for r in cands)):
        test_idx = [i for i, r in enumerate(cands) if r["family"] == family]
        train_idx = [i for i, r in enumerate(cands) if r["family"] != family]
        if not train_idx or len(set(y[i] for i in test_idx)) < 2:
            result["family_heldout"][family] = {
                "n": len(test_idx), "fp": sum(y[i] for i in test_idx),
                "note": "single-class; AUC undefined"}
            continue
        model = LogisticFP().fit([X[i] for i in train_idx], [y[i] for i in train_idx])
        scores = model.predict([X[i] for i in test_idx])
        result["family_heldout"][family] = _metrics(scores, [y[i] for i in test_idx])

    # --- latency: full-train model, per-row predict ---
    full = LogisticFP().fit(X, y)
    started = time.perf_counter()
    reps = 20
    for _ in range(reps):
        full.predict(X)
    elapsed = time.perf_counter() - started
    result["latency"] = {
        "predict_ms_per_row": round(elapsed * 1000 / (reps * max(1, len(X))), 4),
        "rows": len(X), "reps": reps,
    }
    result["full_train_weights"] = {
        name: round(w, 4) for name, w in zip(FEATURE_NAMES, full.weights)}
    result["full_train_bias"] = round(full.bias, 4)
    return result


def summarize(rows: list[dict[str, Any]]) -> dict[str, Any]:
    by_source = Counter(r["source_group"] for r in rows)
    by_outcome = Counter(r["scanner_outcome"] for r in rows)
    by_truth_outcome = Counter(f"{r['ground_truth']}:{r['scanner_outcome']}" for r in rows)
    cands = candidate_rows(rows)
    return {
        "rows": len(rows),
        "by_source": dict(sorted(by_source.items())),
        "by_outcome": dict(sorted(by_outcome.items())),
        "by_truth_outcome": dict(sorted(by_truth_outcome.items())),
        "candidates": len(cands),
        "fp_candidates": sum(r["is_fp_candidate"] for r in cands),
        "tp_candidates": sum(1 - r["is_fp_candidate"] for r in cands),
        "families": dict(sorted(Counter(r["family"] for r in rows).items())),
    }


def write_private_dataset(rows: list[dict[str, Any]], out_dir: Path,
                          evaluation: dict[str, Any]) -> dict[str, Any]:
    out_dir.mkdir(parents=True, exist_ok=True)
    dataset_path = out_dir / "evidence-dataset.jsonl"
    payload = "\n".join(json.dumps(r, ensure_ascii=False, sort_keys=True) for r in rows) + "\n"
    dataset_path.write_bytes(payload.encode("utf-8"))  # no newline translation
    digest = hashlib.sha256(payload.encode("utf-8")).hexdigest()
    manifest = {
        "schema_version": SCHEMA_VERSION,
        "created_unix": int(time.time()),
        "dataset_file": dataset_path.name,
        "dataset_sha256": digest,
        "dataset_bytes": len(payload.encode("utf-8")),
        "summary": summarize(rows),
        "evaluation": evaluation,
        "provenance": {
            "sources": "authorized local labs/fixtures only: tests/fixtures/code_lab, "
                       "lab.py loopback DAST, systematic documented variants of "
                       "code_lab patterns (evidence_dataset.SAST_TEMPLATES), "
                       "synthetic SCA advisories TEST-ADVISORY-0001/0002",
            "external_data": "none",
            "license": "team-internal; no license chosen for ai-look yet - do not "
                       "redistribute until team decides (see docs/licensing-decision-ar.md)",
            "raw_data_policy": "private, outside Git; only aggregate metrics committed",
        },
    }
    (out_dir / "manifest.json").write_text(
        json.dumps(manifest, ensure_ascii=False, indent=2), encoding="utf-8")
    return manifest


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", default=str(DEFAULT_PRIVATE_DIR),
                        help="private output dir (outside Git)")
    parser.add_argument("--variants", type=int, default=8)
    parser.add_argument("--dast", action="store_true",
                        help="also run loopback DAST lab scan (~15-20s)")
    parser.add_argument("--metrics-out", default=None,
                        help="optional path for aggregate metrics JSON (committable)")
    args = parser.parse_args(argv)
    started = time.time()
    rows = build_rows(variants=args.variants, include_dast=args.dast)
    evaluation = evaluate(rows)
    manifest = write_private_dataset(rows, Path(args.out), evaluation)
    aggregate = {"summary": manifest["summary"], "evaluation": evaluation,
                 "dataset_sha256": manifest["dataset_sha256"],
                 "build_seconds": round(time.time() - started, 2)}
    if args.metrics_out:
        Path(args.metrics_out).write_text(
            json.dumps(aggregate, ensure_ascii=False, indent=2), encoding="utf-8")
    print(json.dumps(aggregate, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
