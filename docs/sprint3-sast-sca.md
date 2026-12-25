# Sprint 3 — SAST/SCA + Unified Lifecycle

Sprint 3 adds offline code and dependency scanning to the same core finding
model, SQLite lifecycle, priority baseline, and JSON/CSV reporting used by
DAST. Target code is never imported or executed, and SAST/SCA use no network.

## Commands

```powershell
.venv\Scripts\python.exe main.py sast <path> --json reports\sast.json --csv reports\sast.csv
.venv\Scripts\python.exe main.py sca <path> --advisory-db advisories.json --json reports\sca.json
.venv\Scripts\python.exe main.py scan-code <path> --advisory-db advisories.json --json reports\code.json --csv reports\code.csv
.venv\Scripts\python.exe main.py code-benchmark --json reports\code-benchmark.json
```

Exit codes: `0` for a completed scan (including when findings exist), `1`
only with `--fail-on-findings` when present findings exist, and `2` for usage,
missing-path, configuration, or advisory-database errors.

## SAST scope

Python only, using the standard-library `ast` module. The analyzer performs
bounded intra-file/intra-function taint tracking from common sources such as
`input()`, `request.args/form/json/...`, `sys.argv`, and environment access to
high-confidence sinks:

- dynamic SQL execution (CWE-89)
- command injection (CWE-78)
- dynamic `eval`/`exec` (CWE-95)
- unsafe deserialization / unsafe YAML load (CWE-502)
- hardcoded secrets, redacted in evidence (CWE-798)
- user-controlled file paths (CWE-22)
- user-controlled outbound URLs (CWE-918)
- weak MD5/SHA1 candidates (CWE-327)

A tainted source-to-sink flow is `CONFIRMED`; a dynamic sink with unknown
provenance is an `OPEN` candidate requiring human review. Parameterized SQL,
argument-list subprocess calls with `shell=False`, `yaml.safe_load`, constant
paths/URLs, and environment-backed secrets are safe twins in the fixture lab.

Limits: default maximum 2,000 Python files, 1 MB per file, and 50 MB total.
`.git`, virtual environments, `node_modules`, `vendor`, build output, symlinks,
binary files, and files outside the requested root are skipped and recorded.
This is not full inter-procedural, cross-file, framework-specific, or
multi-language taint analysis.

## SCA scope

Manifests parsed offline:

- `requirements*.txt`
- `pyproject.toml` project, optional, and build-system dependencies
- `package.json`
- `package-lock.json` (including transitive packages)

Vulnerability data comes through a provider interface. The implemented
provider reads a local JSON advisory database supplied with `--advisory-db`;
without one, SCA still inventories dependencies but has zero advisories to
match. No OSV/NVD live lookup is performed or claimed in Sprint 3. A future
provider can implement the same interface.

Exact vulnerable versions are `CONFIRMED`. An unpinned declared range that
overlaps an affected range is an `OPEN` candidate because the installed
version is not proven by the manifest.

Local advisory DB shape:

```json
{
  "advisories": [
    {
      "ecosystem": "pypi",
      "package": "example-package",
      "affected": "<1.1.0",
      "fixed_version": "1.1.0",
      "advisory_id": "EXAMPLE-1",
      "cve_id": "CVE-0000-0000",
      "cwe_id": "CWE-1035",
      "severity": "HIGH",
      "cvss_score": 7.5,
      "source": "your-advisory-source",
      "summary": "Why this range is affected."
    }
  ]
}
```

Do not invent CVE IDs in a production advisory database; use records from a
documented advisory source. The checked-in fixture advisories are synthetic
test records and are labelled as such.

## Unified lifecycle

SAST, SCA, and DAST findings share `Finding`, fingerprinting, priority
scoring, SQLite persistence, and reporting. A complete non-truncated code
scan marks previous findings from the same source as tested:

- still present: `first_seen` is retained and `last_seen` advances;
- disappeared: observation becomes `ABSENT` and status becomes `FIXED`
  (unless already marked `FALSE_POSITIVE`);
- returned after being fixed: status becomes `REOPENED`;
- findings from other sources are not marked fixed or not-tested by a code
  scan, and vice versa when lifecycle sources are supplied.

History is retained in `scan_findings`; findings are not deleted.

## Fixture benchmark

`tests/fixtures/code_lab/` contains vulnerable and safe Python twins plus
vulnerable/safe dependency fixtures. `python main.py code-benchmark` measures
precision/recall against the nine expected fixture findings and reports file,
manifest, dependency, and duration counts.
