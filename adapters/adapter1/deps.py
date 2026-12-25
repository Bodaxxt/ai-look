"""Offline-first SCA for Python and npm manifests.

No network access is performed. Vulnerability data comes from a provider;
the bundled provider reads a local JSON advisory database. A future OSV/NVD
provider can implement the same protocol, but live lookup is not claimed here.
"""
from __future__ import annotations

import json
import os
import re
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, Optional, Protocol

from core_engine import Finding, FindingStatus, Severity
from adapters.adapter1.sast import IGNORED_DIRS

MANIFEST_NAMES = {
    "requirements.txt", "requirements-dev.txt", "pyproject.toml",
    "package.json", "package-lock.json",
}


@dataclass(frozen=True)
class Dependency:
    ecosystem: str
    name: str
    specifier: str
    manifest: str
    exact_version: Optional[str] = None
    direct: bool = True


@dataclass(frozen=True)
class Advisory:
    ecosystem: str
    package: str
    affected: str
    fixed_version: Optional[str] = None
    advisory_id: str = ""
    cve_id: Optional[str] = None
    cwe_id: Optional[str] = None
    severity: str = "HIGH"
    cvss_score: Optional[float] = None
    source: str = "local-advisory-db"
    summary: str = ""


class VulnerabilityProvider(Protocol):
    name: str

    def advisories_for(self, dependency: Dependency) -> Iterable[Advisory]:
        ...


class LocalAdvisoryProvider:
    """JSON advisory DB provider.

    Accepted shapes: a list of advisory objects, or {"advisories": [...]}.
    Required fields: ecosystem, package, affected. Optional: fixed_version,
    advisory_id/id, cve_id/cve, cwe_id/cwe, severity, cvss_score, source,
    summary.
    """

    name = "local-json"

    def __init__(self, advisories: Iterable[Advisory] = ()):
        self._advisories = list(advisories)

    @classmethod
    def from_path(cls, path: str | Path | None) -> "LocalAdvisoryProvider":
        if path is None:
            return cls()
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        rows = data.get("advisories", []) if isinstance(data, dict) else data
        if not isinstance(rows, list):
            raise ValueError("Advisory DB must be a list or {'advisories': [...]}")
        advisories = []
        for row in rows:
            if not isinstance(row, dict):
                raise ValueError("Each advisory must be an object")
            advisories.append(Advisory(
                ecosystem=str(row["ecosystem"]).lower(),
                package=_normalize_name(str(row["package"])),
                affected=str(row["affected"]),
                fixed_version=row.get("fixed_version") or row.get("fixed"),
                advisory_id=str(row.get("advisory_id") or row.get("id") or row.get("cve_id") or row.get("cve") or ""),
                cve_id=row.get("cve_id") or row.get("cve"),
                cwe_id=row.get("cwe_id") or row.get("cwe"),
                severity=str(row.get("severity", "HIGH")).upper(),
                cvss_score=row.get("cvss_score"),
                source=str(row.get("source", "local-advisory-db")),
                summary=str(row.get("summary", "")),
            ))
        return cls(advisories)

    @property
    def count(self) -> int:
        return len(self._advisories)

    def advisories_for(self, dependency: Dependency) -> Iterable[Advisory]:
        return [
            a for a in self._advisories
            if a.ecosystem == dependency.ecosystem
            and a.package == _normalize_name(dependency.name)
        ]


@dataclass
class SCAResult:
    findings: list[Finding] = field(default_factory=list)
    dependencies: list[Dependency] = field(default_factory=list)
    manifests_scanned: int = 0
    manifests_skipped: int = 0
    skipped: list[dict] = field(default_factory=list)
    truncated: bool = False
    provider: str = "local-json"
    advisory_count: int = 0

    def summary(self) -> dict:
        return {
            "manifests_scanned": self.manifests_scanned,
            "manifests_skipped": self.manifests_skipped,
            "dependencies": len(self.dependencies),
            "provider": self.provider,
            "advisory_count": self.advisory_count,
            "network_used": False,
            "truncated": self.truncated,
            "skipped": self.skipped,
        }


def _normalize_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name.strip().lower())


def _version_key(version: str) -> tuple:
    version = version.strip().lstrip("v=").split("+", 1)[0]
    main, _, pre = version.partition("-")
    parts = []
    for piece in main.split("."):
        match = re.match(r"(\d+)", piece)
        parts.append(int(match.group(1)) if match else 0)
    while len(parts) < 4:
        parts.append(0)
    # Release > prerelease for the same numeric version.
    return (*parts, 0 if pre else 1, pre)


def _compare(a: str, b: str) -> int:
    ka, kb = _version_key(a), _version_key(b)
    return (ka > kb) - (ka < kb)


def _clauses(specifier: str) -> list[tuple[str, str]]:
    spec = specifier.strip()
    if spec in {"", "*", "latest"}:
        return []
    if spec.startswith("^"):
        base = spec[1:].strip()
        nums = [int(x) if x.isdigit() else 0 for x in base.split(".")[:3]]
        while len(nums) < 3:
            nums.append(0)
        if nums[0] > 0:
            upper = f"{nums[0] + 1}.0.0"
        elif nums[1] > 0:
            upper = f"0.{nums[1] + 1}.0"
        else:
            upper = f"0.0.{nums[2] + 1}"
        return [(">=", base), ("<", upper)]
    if spec.startswith("~"):
        base = spec[1:].strip()
        nums = [int(x) if x.isdigit() else 0 for x in base.split(".")[:3]]
        while len(nums) < 3:
            nums.append(0)
        return [(">=", base), ("<", f"{nums[0]}.{nums[1] + 1}.0")]
    clauses = []
    for raw in re.split(r"[, ]+", spec):
        raw = raw.strip()
        if not raw or raw == "*":
            continue
        match = re.match(r"^(===|==|!=|>=|<=|~=|>|<)?\s*([^\s,;]+)$", raw)
        if not match:
            continue
        op, version = match.groups()
        op = op or "=="
        if version.endswith(".*"):
            base = version[:-2]
            nums = base.split(".")
            upper_nums = [int(x) if x.isdigit() else 0 for x in nums]
            upper_nums[-1] += 1
            clauses.extend([(">=", base), ("<", ".".join(map(str, upper_nums)))])
        elif op == "~=":
            nums = [int(x) if x.isdigit() else 0 for x in version.split(".")]
            upper = nums[:-1] or [nums[0]]
            upper[-1] += 1
            clauses.extend([(">=", version), ("<", ".".join(map(str, upper)))])
        else:
            clauses.append((op, version))
    return clauses


def version_satisfies(version: str, specifier: str) -> bool:
    for op, wanted in _clauses(specifier):
        cmp = _compare(version, wanted)
        ok = {
            "==": cmp == 0, "===": cmp == 0, "!=": cmp != 0,
            ">": cmp > 0, ">=": cmp >= 0, "<": cmp < 0, "<=": cmp <= 0,
        }[op]
        if not ok:
            return False
    return True


def specifiers_overlap(left: str, right: str) -> bool:
    """Conservative overlap check for common version ranges."""
    candidates = {"0.0.0", "9999.0.0"}
    for spec in (left, right):
        for _op, version in _clauses(spec):
            candidates.add(version)
            nums = [int(x) if x.isdigit() else 0 for x in version.split("-")[0].split(".")]
            while len(nums) < 3:
                nums.append(0)
            candidates.add(f"{nums[0]}.{nums[1]}.{nums[2] + 1}")
            candidates.add(f"{nums[0]}.{nums[1] + 1}.0")
            candidates.add(f"{nums[0] + 1}.0.0")
    return any(
        version_satisfies(candidate, left) and version_satisfies(candidate, right)
        for candidate in candidates
    )


def _exact_from_specifier(specifier: str) -> Optional[str]:
    clauses = _clauses(specifier)
    if len(clauses) == 1 and clauses[0][0] in {"==", "==="}:
        return clauses[0][1]
    return None


def _parse_requirement(text: str) -> Optional[tuple[str, str]]:
    text = text.split(";", 1)[0].strip()
    text = re.sub(r"\s+#.*$", "", text).strip()
    if not text or text.startswith(("#", "-", "git+", "http://", "https://")):
        return None
    match = re.match(r"^([A-Za-z0-9_.-]+)(\[[^\]]*\])?\s*(.*)$", text)
    if not match:
        return None
    return match.group(1), match.group(3).strip() or "*"


class DependencyAdapter:
    """Offline SCA adapter emitting unified core findings."""

    def __init__(
        self,
        provider: Optional[VulnerabilityProvider] = None,
        *,
        max_manifests: int = 500,
        max_manifest_bytes: int = 5_000_000,
    ):
        self.provider = provider or LocalAdvisoryProvider()
        self.max_manifests = max_manifests
        self.max_manifest_bytes = max_manifest_bytes

    def _manifests(self, requested: Path, result: SCAResult) -> tuple[Path, list[Path]]:
        if requested.is_file():
            if requested.is_symlink():
                result.manifests_skipped += 1
                result.skipped.append({"path": requested.name, "reason": "symlink"})
                return requested.resolve().parent, []
            return requested.resolve().parent, [requested.resolve()]
        root = requested.resolve()
        found: list[Path] = []
        for current, dirs, files in os.walk(requested, topdown=True, followlinks=False):
            current_path = Path(current)
            kept = []
            for dirname in sorted(dirs):
                child = current_path / dirname
                if dirname in IGNORED_DIRS or child.is_symlink():
                    result.manifests_skipped += 1
                    result.skipped.append({
                        "path": child.relative_to(requested).as_posix(),
                        "reason": "ignored-or-symlink-directory",
                    })
                else:
                    kept.append(dirname)
            dirs[:] = kept
            found.extend(
                current_path / name for name in sorted(files)
                if name in MANIFEST_NAMES or (name.startswith("requirements") and name.endswith(".txt"))
            )
        return root, found

    def _parse_manifest(self, root: Path, path: Path) -> list[Dependency]:
        rel = path.relative_to(root).as_posix()
        deps: list[Dependency] = []
        if path.name.startswith("requirements") and path.suffix == ".txt":
            for line in path.read_text(encoding="utf-8", errors="strict").splitlines():
                parsed = _parse_requirement(line)
                if parsed:
                    name, spec = parsed
                    deps.append(Dependency("pypi", _normalize_name(name), spec, rel, _exact_from_specifier(spec)))
        elif path.name == "pyproject.toml":
            data = tomllib.loads(path.read_text(encoding="utf-8"))
            groups = [data.get("project", {}).get("dependencies", [])]
            groups.extend(data.get("project", {}).get("optional-dependencies", {}).values())
            groups.append(data.get("build-system", {}).get("requires", []))
            for group in groups:
                for item in group or []:
                    parsed = _parse_requirement(str(item))
                    if parsed:
                        name, spec = parsed
                        deps.append(Dependency("pypi", _normalize_name(name), spec, rel, _exact_from_specifier(spec)))
        elif path.name == "package.json":
            data = json.loads(path.read_text(encoding="utf-8"))
            for section in ("dependencies", "devDependencies", "optionalDependencies"):
                for name, spec in (data.get(section) or {}).items():
                    spec = str(spec)
                    deps.append(Dependency("npm", _normalize_name(name), spec, rel, _exact_from_specifier(spec)))
        elif path.name == "package-lock.json":
            data = json.loads(path.read_text(encoding="utf-8"))
            packages = data.get("packages") or {}
            for location, meta in packages.items():
                if not location or not isinstance(meta, dict) or not meta.get("version"):
                    continue
                name = location.rsplit("node_modules/", 1)[-1]
                version = str(meta["version"])
                deps.append(Dependency(
                    "npm", _normalize_name(name), f"=={version}", rel, version,
                    direct=False,
                ))
            # npm lockfile v1 fallback.
            for name, meta in (data.get("dependencies") or {}).items():
                if isinstance(meta, dict) and meta.get("version"):
                    version = str(meta["version"])
                    deps.append(Dependency("npm", _normalize_name(name), f"=={version}", rel, version, direct=False))
        return deps

    def scan_path(self, source_path: str | Path) -> SCAResult:
        requested = Path(source_path)
        if not requested.exists():
            raise FileNotFoundError(f"SCA path does not exist: {source_path}")
        result = SCAResult(
            provider=getattr(self.provider, "name", type(self.provider).__name__),
            advisory_count=getattr(self.provider, "count", 0),
        )
        root, manifests = self._manifests(requested, result)
        seen_deps: set[tuple] = set()
        for manifest in manifests:
            if result.manifests_scanned >= self.max_manifests:
                result.truncated = True
                result.manifests_skipped += 1
                result.skipped.append({"path": str(manifest), "reason": "scan-limit"})
                continue
            try:
                if manifest.is_symlink():
                    raise ValueError("symlink")
                resolved = manifest.resolve()
                resolved.relative_to(root)
                if resolved.stat().st_size > self.max_manifest_bytes:
                    raise ValueError("manifest-too-large")
                parsed = self._parse_manifest(root, resolved)
            except (OSError, UnicodeDecodeError, ValueError, json.JSONDecodeError, tomllib.TOMLDecodeError) as exc:
                result.manifests_skipped += 1
                result.skipped.append({
                    "path": str(manifest),
                    "reason": str(exc) if isinstance(exc, ValueError) else type(exc).__name__,
                })
                continue
            result.manifests_scanned += 1
            for dep in parsed:
                key = (dep.ecosystem, dep.name, dep.specifier, dep.manifest)
                if key not in seen_deps:
                    seen_deps.add(key)
                    result.dependencies.append(dep)

        for dep in result.dependencies:
            for advisory in self.provider.advisories_for(dep):
                exact = dep.exact_version
                if exact:
                    if not version_satisfies(exact, advisory.affected):
                        continue
                    status, confidence = FindingStatus.CONFIRMED, 0.95
                    match_kind = "exact-version"
                else:
                    if not specifiers_overlap(dep.specifier, advisory.affected):
                        continue
                    status, confidence = FindingStatus.OPEN, 0.65
                    match_kind = "range-overlap; installed version not pinned"
                try:
                    severity = Severity(advisory.severity)
                except ValueError:
                    severity = Severity.HIGH
                advisory_id = advisory.advisory_id or advisory.cve_id or "local-advisory"
                result.findings.append(Finding(
                    type="SCA-VULNERABLE-DEPENDENCY",
                    target=f"{dep.ecosystem}:{dep.name}",
                    parameter=f"{dep.manifest}:{advisory_id}",
                    method="SCA",
                    severity=severity,
                    confidence=confidence,
                    cvss_score=advisory.cvss_score,
                    evidence=[
                        f"package={dep.name}; ecosystem={dep.ecosystem}; manifest={dep.manifest}",
                        f"declared={dep.specifier}; exact_version={exact or 'not-pinned'}; match={match_kind}",
                        f"advisory={advisory_id}; cve={advisory.cve_id or 'none'}; affected={advisory.affected}; fixed={advisory.fixed_version or 'unknown'}; source={advisory.source}",
                        advisory.summary or "Local advisory matched this dependency.",
                        "analysis=offline-sca; no network lookup was performed",
                    ],
                    source="SCA",
                    status=status,
                    remediation=(
                        f"Upgrade {dep.name} to {advisory.fixed_version} or later and retest."
                        if advisory.fixed_version else
                        f"Review {dep.name} against {advisory_id} and upgrade to a fixed release."
                    ),
                    cwe_id=advisory.cwe_id,
                    requires_human_review=status == FindingStatus.OPEN,
                ))
        return result

    async def scan(self, source_path: str):
        return self.scan_path(source_path).findings
