"""Bounded offline Python SAST using stdlib AST; target code is never executed.

Analysis is intentionally intra-file/intra-function. It distinguishes common
tainted source-to-sink flows and safe twins without claiming full
inter-procedural or cross-file taint tracking.
"""
from __future__ import annotations

import ast
import hashlib
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, Optional

from core_engine import Finding, FindingStatus, Severity

IGNORED_DIRS = {
    ".git", ".hg", ".svn", ".venv", "venv", "env", "__pycache__",
    "node_modules", "vendor", "dist", "build", ".tox", ".mypy_cache",
    ".pytest_cache", "site-packages",
}
SECRET_NAME = re.compile(
    r"(password|passwd|pwd|api[_-]?key|secret|token|private[_-]?key|access[_-]?key)",
    re.IGNORECASE,
)
PLACEHOLDERS = {
    "", "changeme", "change-me", "example", "placeholder", "your-password",
    "your_api_key", "xxxxxxxx", "********", "password", "secret", "token",
}
SANITIZERS = {
    "int", "float", "bool", "len", "shlex.quote", "html.escape",
    "urllib.parse.quote", "urllib.parse.quote_plus", "bleach.clean",
}
REQUEST_ATTRS = {
    "args", "form", "values", "json", "data", "headers", "cookies",
    "files", "query_params", "path_params", "body",
}


@dataclass
class SASTResult:
    findings: list[Finding] = field(default_factory=list)
    files_scanned: int = 0
    files_skipped: int = 0
    bytes_scanned: int = 0
    skipped: list[dict] = field(default_factory=list)
    truncated: bool = False

    def summary(self) -> dict:
        return {
            "files_scanned": self.files_scanned,
            "files_skipped": self.files_skipped,
            "bytes_scanned": self.bytes_scanned,
            "truncated": self.truncated,
            "skipped": self.skipped,
        }


def _dotted(node: ast.AST) -> str:
    parts: list[str] = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
        return ".".join(reversed(parts))
    return ""


def _redact(line: str) -> str:
    line = re.sub(
        r"(?i)\b(password|passwd|pwd|api[_-]?key|secret|token|private[_-]?key|access[_-]?key)\b(\s*[:=]\s*)(['\"]).*?\3",
        r"\1\2\3<redacted>\3",
        line.strip(),
    )
    line = re.sub(r"(?i)(bearer\s+)[A-Za-z0-9._~+/=-]{8,}", r"\1<redacted>", line)
    return line[:240]


class _FileAnalyzer(ast.NodeVisitor):
    def __init__(self, *, root: Path, path: Path, source: str):
        self.root = root
        self.path = path
        self.rel = path.relative_to(root).as_posix() if path != root else path.name
        self.lines = source.splitlines()
        self.findings: list[Finding] = []
        self.aliases: dict[str, str] = {}
        self.tainted: set[str] = set()
        self.scope_stack: list[str] = ["<module>"]
        self._seen: set[tuple[str, int, str]] = set()

    def _resolved(self, node: ast.AST) -> str:
        name = _dotted(node)
        if not name:
            return ""
        first, _, rest = name.partition(".")
        base = self.aliases.get(first, first)
        return f"{base}.{rest}" if rest else base

    def _is_source(self, node: ast.AST) -> bool:
        if isinstance(node, ast.Call):
            if self._resolved(node.func) in {"input", "os.getenv", "os.environ.get"}:
                return True
            if isinstance(node.func, ast.Attribute) and node.func.attr in {"get", "getlist"}:
                return self._is_source(node.func.value)
        name = _dotted(node)
        if name in {"sys.argv", "os.environ"}:
            return True
        parts = name.split(".")
        return len(parts) >= 2 and parts[-2] == "request" and parts[-1] in REQUEST_ATTRS

    def _tainted_expr(self, node: Optional[ast.AST]) -> bool:
        if node is None:
            return False
        if self._is_source(node):
            return True
        if isinstance(node, ast.Name):
            return node.id in self.tainted
        if isinstance(node, ast.Call):
            if self._resolved(node.func) in SANITIZERS:
                return False
            return any(self._tainted_expr(a) for a in node.args) or any(
                self._tainted_expr(k.value) for k in node.keywords
            )
        return any(self._tainted_expr(c) for c in ast.iter_child_nodes(node))

    def _dynamic_expr(self, node: Optional[ast.AST]) -> bool:
        if node is None or isinstance(node, ast.Constant):
            return False
        if isinstance(node, ast.JoinedStr):
            return any(not isinstance(v, ast.Constant) for v in node.values)
        if isinstance(node, ast.BinOp):
            return not (
                isinstance(node.left, ast.Constant)
                and isinstance(node.right, ast.Constant)
            )
        if isinstance(node, ast.Call):
            return _dotted(node.func).endswith((".format", ".format_map")) or self._tainted_expr(node)
        return self._tainted_expr(node)

    def _add(self, node, *, rule, title, cwe, severity, confidence, status, sink, remediation):
        line_no = getattr(node, "lineno", 1)
        key = (rule, line_no, sink)
        if key in self._seen:
            return
        self._seen.add(key)
        snippet = _redact(self.lines[line_no - 1] if 0 < line_no <= len(self.lines) else "")
        digest = hashlib.sha256(snippet.encode()).hexdigest()[:10]
        qualname = ".".join(self.scope_stack)
        self.findings.append(Finding(
            type=rule,
            target=self.rel,
            parameter=f"{qualname}:{sink}:{digest}",
            method="SAST",
            severity=severity,
            confidence=confidence,
            evidence=[
                f"rule={rule}; title={title}; file={self.rel}; line={line_no}; function={qualname}; sink={sink}",
                f"snippet={snippet}",
                "analysis=python-ast-intra-file; target code was not executed",
            ],
            source="SAST",
            status=status,
            remediation=remediation,
            cwe_id=cwe,
            requires_human_review=status == FindingStatus.OPEN,
        ))

    def visit_Import(self, node: ast.Import) -> None:
        for alias in node.names:
            self.aliases[alias.asname or alias.name.split(".")[0]] = alias.name
        self.generic_visit(node)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        for alias in node.names:
            full = f"{node.module}.{alias.name}" if node.module else alias.name
            self.aliases[alias.asname or alias.name] = full
        self.generic_visit(node)

    def _check_secret(self, targets: Iterable[ast.AST], value: ast.AST) -> None:
        if not isinstance(value, ast.Constant) or not isinstance(value.value, str):
            return
        if len(value.value) < 8 or value.value.strip().lower() in PLACEHOLDERS:
            return
        for target in targets:
            leaf = _dotted(target).rsplit(".", 1)[-1]
            if leaf and SECRET_NAME.search(leaf):
                self._add(
                    value, rule="SAST-HARDCODED-SECRET", title="Hardcoded secret",
                    cwe="CWE-798", severity=Severity.HIGH, confidence=0.92,
                    status=FindingStatus.CONFIRMED, sink=leaf,
                    remediation="Move the secret to a secret manager/environment variable and rotate it.",
                )

    def _assign_taint(self, targets: Iterable[ast.AST], value: ast.AST) -> None:
        tainted = self._tainted_expr(value)
        for target in targets:
            for child in ast.walk(target):
                if isinstance(child, ast.Name) and isinstance(child.ctx, ast.Store):
                    (self.tainted.add if tainted else self.tainted.discard)(child.id)

    def visit_Assign(self, node: ast.Assign) -> None:
        self._check_secret(node.targets, node.value)
        self.generic_visit(node)
        self._assign_taint(node.targets, node.value)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        if node.value is not None:
            self._check_secret([node.target], node.value)
            self.generic_visit(node)
            self._assign_taint([node.target], node.value)

    def visit_AugAssign(self, node: ast.AugAssign) -> None:
        self.generic_visit(node)
        if self._tainted_expr(node.value) and isinstance(node.target, ast.Name):
            self.tainted.add(node.target.id)

    def _visit_function(self, node) -> None:
        outer = set(self.tainted)
        self.scope_stack.append(node.name)
        for child in node.body:
            self.visit(child)
        self.scope_stack.pop()
        self.tainted = outer

    visit_FunctionDef = _visit_function
    visit_AsyncFunctionDef = _visit_function

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        self.scope_stack.append(node.name)
        for child in node.body:
            self.visit(child)
        self.scope_stack.pop()

    def visit_Call(self, node: ast.Call) -> None:
        name = self._resolved(node.func)
        leaf = name.rsplit(".", 1)[-1]
        first = node.args[0] if node.args else None
        tainted = self._tainted_expr(first)
        dynamic = self._dynamic_expr(first)
        keywords = {kw.arg: kw.value for kw in node.keywords if kw.arg}

        if leaf in {"execute", "executemany", "executescript"} and first is not None and dynamic:
            self._add(
                node, rule="SAST-SQL-INJECTION", title="Dynamic SQL execution",
                cwe="CWE-89", severity=Severity.HIGH,
                confidence=0.95 if tainted else 0.78,
                status=FindingStatus.CONFIRMED if tainted else FindingStatus.OPEN,
                sink=leaf,
                remediation="Use a constant query with bound parameters; never format input into SQL.",
            )
        elif name in {"os.system", "os.popen"} or (
            name.startswith("subprocess.")
            and leaf in {"run", "Popen", "call", "check_call", "check_output", "getoutput", "getstatusoutput"}
        ):
            shell = isinstance(keywords.get("shell"), ast.Constant) and keywords["shell"].value is True
            list_tainted = isinstance(first, (ast.List, ast.Tuple)) and any(
                self._tainted_expr(e) for e in first.elts
            )
            if (shell and dynamic) or (name in {"os.system", "os.popen"} and dynamic) or list_tainted:
                strong = tainted or list_tainted
                self._add(
                    node, rule="SAST-COMMAND-INJECTION", title="Dynamic command execution",
                    cwe="CWE-78", severity=Severity.HIGH,
                    confidence=0.95 if strong else 0.78,
                    status=FindingStatus.CONFIRMED if strong else FindingStatus.OPEN,
                    sink=name,
                    remediation="Use an argument list with shell=False and allowlist validated values.",
                )
        elif name in {"eval", "exec"} and first is not None and dynamic:
            self._add(
                node, rule="SAST-CODE-INJECTION", title="Dynamic eval/exec",
                cwe="CWE-95", severity=Severity.HIGH,
                confidence=0.95 if tainted else 0.8,
                status=FindingStatus.CONFIRMED if tainted else FindingStatus.OPEN,
                sink=name,
                remediation="Remove eval/exec; use a safe parser or allowlisted dispatch.",
            )
        elif name in {
            "pickle.loads", "pickle.load", "marshal.loads", "marshal.load",
            "dill.loads", "cloudpickle.loads",
        }:
            self._add(
                node, rule="SAST-UNSAFE-DESERIALIZATION", title="Unsafe deserialization",
                cwe="CWE-502", severity=Severity.HIGH,
                confidence=0.95 if tainted else 0.86,
                status=FindingStatus.CONFIRMED, sink=name,
                remediation="Use a data-only format such as JSON, or verify a signature first.",
            )
        elif name == "yaml.load":
            loader = keywords.get("Loader")
            loader_name = self._resolved(loader) if loader is not None else ""
            if "SafeLoader" not in loader_name:
                self._add(
                    node, rule="SAST-UNSAFE-DESERIALIZATION", title="Unsafe YAML load",
                    cwe="CWE-502", severity=Severity.HIGH, confidence=0.88,
                    status=FindingStatus.CONFIRMED, sink=name,
                    remediation="Use yaml.safe_load or Loader=SafeLoader.",
                )
        elif name in {"open", "io.open", "os.open"} or leaf in {"send_file", "send_from_directory"}:
            if first is not None and (tainted or dynamic):
                self._add(
                    node, rule="SAST-PATH-TRAVERSAL", title="User-controlled file path",
                    cwe="CWE-22", severity=Severity.HIGH,
                    confidence=0.92 if tainted else 0.72,
                    status=FindingStatus.CONFIRMED if tainted else FindingStatus.OPEN,
                    sink=name or leaf,
                    remediation="Resolve under an allowlisted base directory and reject escapes.",
                )
        elif name in {
            "requests.get", "requests.post", "requests.put", "requests.patch",
            "requests.delete", "requests.head", "requests.request",
            "httpx.get", "httpx.post", "httpx.request", "urllib.request.urlopen",
        }:
            url_arg = first or keywords.get("url")
            if url_arg is not None and self._tainted_expr(url_arg):
                self._add(
                    node, rule="SAST-SSRF", title="User-controlled outbound URL",
                    cwe="CWE-918", severity=Severity.HIGH, confidence=0.9,
                    status=FindingStatus.CONFIRMED, sink=name,
                    remediation="Allowlist scheme/host/port and block private/link-local destinations.",
                )
        elif name in {"hashlib.md5", "hashlib.sha1"}:
            flag = keywords.get("usedforsecurity")
            if not (isinstance(flag, ast.Constant) and flag.value is False):
                self._add(
                    node, rule="SAST-WEAK-HASH", title="Weak hash function",
                    cwe="CWE-327", severity=Severity.MEDIUM, confidence=0.7,
                    status=FindingStatus.OPEN, sink=name,
                    remediation="Use SHA-256+ for integrity and Argon2/bcrypt for passwords.",
                )
        self.generic_visit(node)


class SASTAdapter:
    """Offline Python SAST adapter emitting unified core findings."""

    def __init__(self, *, max_files=2000, max_file_bytes=1_000_000, max_total_bytes=50_000_000):
        self.max_files = max_files
        self.max_file_bytes = max_file_bytes
        self.max_total_bytes = max_total_bytes

    def scan_path(self, source_path: str | Path) -> SASTResult:
        requested = Path(source_path)
        if not requested.exists():
            raise FileNotFoundError(f"SAST path does not exist: {source_path}")
        root = requested.resolve() if requested.is_dir() else requested.resolve().parent
        result = SASTResult()
        candidates: list[Path] = []

        if requested.is_file():
            if requested.is_symlink():
                result.files_skipped = 1
                result.skipped.append({"path": requested.name, "reason": "symlink"})
                return result
            candidates = [requested.resolve()]
        else:
            for current, dirs, files in os.walk(requested, topdown=True, followlinks=False):
                current_path = Path(current)
                kept = []
                for dirname in sorted(dirs):
                    child = current_path / dirname
                    rel = child.relative_to(requested).as_posix()
                    if dirname in IGNORED_DIRS:
                        result.files_skipped += 1
                        result.skipped.append({"path": rel, "reason": "ignored-directory"})
                    elif child.is_symlink():
                        result.files_skipped += 1
                        result.skipped.append({"path": rel, "reason": "symlink-directory"})
                    else:
                        kept.append(dirname)
                dirs[:] = kept
                candidates.extend(current_path / f for f in sorted(files) if f.endswith(".py"))

        for path in candidates:
            if result.files_scanned >= self.max_files or result.bytes_scanned >= self.max_total_bytes:
                result.truncated = True
                result.files_skipped += 1
                result.skipped.append({"path": str(path), "reason": "scan-limit"})
                continue
            try:
                if path.is_symlink():
                    raise ValueError("symlink")
                resolved = path.resolve()
                resolved.relative_to(root)
                if resolved.stat().st_size > self.max_file_bytes:
                    raise ValueError("file-too-large")
                raw = resolved.read_bytes()
                if b"\x00" in raw[:8192]:
                    raise ValueError("binary")
                source = raw.decode("utf-8")
                tree = ast.parse(source, filename=str(resolved))
            except (OSError, UnicodeDecodeError, SyntaxError, ValueError) as exc:
                result.files_skipped += 1
                reason = str(exc) if isinstance(exc, ValueError) else type(exc).__name__
                result.skipped.append({"path": str(path), "reason": reason})
                continue
            analyzer = _FileAnalyzer(root=root, path=resolved, source=source)
            analyzer.visit(tree)
            result.findings.extend(analyzer.findings)
            result.files_scanned += 1
            result.bytes_scanned += len(raw)
        return result

    async def scan(self, source_path: str):
        return self.scan_path(source_path).findings
