"""Core repository auditing logic."""

import os
import re
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Pattern, Sequence, Tuple


IGNORED_DIRECTORIES = {
    ".git",
    ".hg",
    ".svn",
    ".mypy_cache",
    ".pytest_cache",
    ".ruff_cache",
    ".tox",
    ".venv",
    "__pycache__",
    "build",
    "dist",
    "node_modules",
    "venv",
}

TEXT_EXTENSIONS = {
    ".cfg",
    ".css",
    ".csv",
    ".go",
    ".html",
    ".ini",
    ".js",
    ".json",
    ".jsx",
    ".lock",
    ".md",
    ".mjs",
    ".py",
    ".rs",
    ".sh",
    ".toml",
    ".ts",
    ".tsx",
    ".txt",
    ".yaml",
    ".yml",
}

PACKAGE_FILES = {
    "Cargo.toml",
    "go.mod",
    "package.json",
    "pyproject.toml",
    "setup.cfg",
    "setup.py",
}

PLACEHOLDER_RE = re.compile(
    (
        r"(?i)\b("
        + "to" "do"
        + r":?\s+write|"
        + "coming " "soon"
        + "|"
        + "lorem " "ipsum"
        + "|"
        + "replace " "me"
        + "|"
        + "t" "bd"
        + r")\b"
    )
)

TODO_RE = re.compile(r"(?i)(?:^|[\s#/*<!(.-])(?:todo|fixme|hack|xxx)\s*[:)-]")


@dataclass(frozen=True)
class AuditOptions:
    """Configuration for a repository audit."""

    max_file_bytes: int = 5 * 1024 * 1024
    max_scan_bytes: int = 512 * 1024
    extra_terms: Tuple[str, ...] = ()


@dataclass(frozen=True)
class Finding:
    """One audit finding."""

    severity: str
    code: str
    title: str
    detail: str
    path: Optional[str] = None
    line: Optional[int] = None
    recommendation: Optional[str] = None

    def to_dict(self) -> Dict[str, object]:
        return {
            "severity": self.severity,
            "code": self.code,
            "title": self.title,
            "detail": self.detail,
            "path": self.path,
            "line": self.line,
            "recommendation": self.recommendation,
        }


@dataclass
class AuditReport:
    """Complete result for one repository audit."""

    root: Path
    files_checked: int
    bytes_checked: int
    findings: List[Finding] = field(default_factory=list)

    @property
    def has_failures(self) -> bool:
        return any(f.severity == "fail" for f in self.findings)

    @property
    def score(self) -> int:
        penalties = {"fail": 14, "warn": 5, "info": 1}
        total = sum(penalties.get(f.severity, 0) for f in self.findings)
        return max(0, min(100, 100 - total))

    def counts_by_severity(self) -> Dict[str, int]:
        counts = {"pass": 0, "warn": 0, "fail": 0, "info": 0}
        for finding in self.findings:
            counts[finding.severity] = counts.get(finding.severity, 0) + 1
        return counts

    def to_dict(self) -> Dict[str, object]:
        return {
            "root": str(self.root),
            "files_checked": self.files_checked,
            "bytes_checked": self.bytes_checked,
            "score": self.score,
            "counts": self.counts_by_severity(),
            "findings": [finding.to_dict() for finding in self.findings],
        }

    def to_markdown(self) -> str:
        counts = self.counts_by_severity()
        lines = [
            "# Repository Readiness Report",
            "",
            "Root: `{}`".format(self.root),
            "",
            "Score: **{}/100**".format(self.score),
            "",
            "| Severity | Count |",
            "| --- | ---: |",
            "| Pass | {} |".format(counts.get("pass", 0)),
            "| Warn | {} |".format(counts.get("warn", 0)),
            "| Fail | {} |".format(counts.get("fail", 0)),
            "| Info | {} |".format(counts.get("info", 0)),
            "",
            "Files checked: `{}`".format(self.files_checked),
            "Bytes checked: `{}`".format(self.bytes_checked),
            "",
        ]

        for severity, heading in (
            ("fail", "Failures"),
            ("warn", "Warnings"),
            ("info", "Notes"),
            ("pass", "Passed Checks"),
        ):
            group = [finding for finding in self.findings if finding.severity == severity]
            if not group:
                continue
            lines.extend(["## {}".format(heading), ""])
            for finding in group:
                location = ""
                if finding.path:
                    location = " (`{}`".format(finding.path)
                    if finding.line:
                        location += ":{}".format(finding.line)
                    location += ")"
                lines.append("- **{}**{}: {}".format(finding.title, location, finding.detail))
                if finding.recommendation:
                    lines.append("  Recommendation: {}".format(finding.recommendation))
            lines.append("")

        return "\n".join(lines).rstrip()


@dataclass(frozen=True)
class SecretRule:
    code: str
    title: str
    pattern: Pattern[str]
    recommendation: str


def default_secret_rules() -> Tuple[SecretRule, ...]:
    return (
        SecretRule(
            "private-key",
            "Private key block found",
            re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
            "Remove the key from the repository and rotate it if it was real.",
        ),
        SecretRule(
            "cloud-key",
            "Cloud access key pattern found",
            re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
            "Move credentials to a secret manager and rotate exposed keys.",
        ),
        SecretRule(
            "github-token",
            "GitHub token pattern found",
            re.compile(r"\bgh[pousr]_[A-Za-z0-9_]{20,}\b"),
            "Revoke the token and use environment-based secrets.",
        ),
        SecretRule(
            "slack-token",
            "Slack token pattern found",
            re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b"),
            "Revoke the token and keep bot credentials out of source control.",
        ),
        SecretRule(
            "secret-assignment",
            "Secret-looking assignment found",
            re.compile(
                r"(?i)\b(api[_-]?key|client[_-]?secret|password|secret|token)\b\s*[:=]\s*[\"']?[^\"'\s]{8,}"
            ),
            "Replace real values with documented environment variables or examples.",
        ),
        SecretRule(
            "env-assignment",
            "Environment secret assignment found",
            re.compile(
                r"(?i)\b(OPENAI_API_KEY|AWS_SECRET_ACCESS_KEY|DATABASE_URL)\b\s*[:=]\s*[\"']?[^\"'\s]{8,}"
            ),
            "Use .env.example for names only, and keep real values outside the repo.",
        ),
        SecretRule(
            "local-path",
            "Local machine path found",
            re.compile(r"(/Users/[A-Za-z0-9._-]+/|C:\\Users\\[A-Za-z0-9._-]+\\)"),
            "Replace local absolute paths with relative paths or documented placeholders.",
        ),
    )


def audit_repository(root: Path, options: AuditOptions = AuditOptions()) -> AuditReport:
    if not root.exists():
        raise FileNotFoundError("Repository path does not exist: {}".format(root))
    if not root.is_dir():
        raise NotADirectoryError("Repository path is not a directory: {}".format(root))

    files = list(iter_files(root))
    bytes_checked = sum(safe_size(path) for path in files)
    findings: List[Finding] = []

    check_documentation(root, findings)
    check_license(root, findings)
    check_gitignore(root, findings)
    check_package_metadata(root, findings)
    check_file_hygiene(root, files, findings, options)
    check_sensitive_content(root, files, findings, options)
    check_todo_density(root, files, findings, options)
    check_git_status(root, findings)

    return AuditReport(
        root=root,
        files_checked=len(files),
        bytes_checked=bytes_checked,
        findings=sort_findings(findings),
    )


def iter_files(root: Path) -> Iterable[Path]:
    for current_root, dirnames, filenames in os.walk(str(root)):
        dirnames[:] = [
            dirname for dirname in dirnames if dirname not in IGNORED_DIRECTORIES
        ]
        for filename in filenames:
            path = Path(current_root) / filename
            if path.name == ".DS_Store":
                continue
            yield path


def safe_size(path: Path) -> int:
    try:
        return path.stat().st_size
    except OSError:
        return 0


def check_documentation(root: Path, findings: List[Finding]) -> None:
    readme = find_first(root, ("README.md", "README.rst", "README.txt"))
    if not readme:
        findings.append(
            Finding(
                "fail",
                "missing-readme",
                "README missing",
                "No README file was found.",
                recommendation="Add a README that explains purpose, install, usage, and license.",
            )
        )
        return

    text = read_text(readme)
    relative = relpath(root, readme)
    if len(text.strip()) < 600:
        findings.append(
            Finding(
                "warn",
                "thin-readme",
                "README is thin",
                "README has fewer than 600 non-empty characters.",
                path=relative,
                recommendation="Add concrete setup, usage, examples, and project status.",
            )
        )
    else:
        findings.append(
            Finding(
                "pass",
                "readme-present",
                "README looks meaningful",
                "README exists and has enough content for a first review.",
                path=relative,
            )
        )

    expected_sections = {
        "install": ("install", "installation", "setup", "安装", "配置"),
        "usage": ("usage", "quickstart", "example", "使用", "示例"),
        "license": ("license", "许可", "开源协议"),
    }
    lowered = text.lower()
    for section, keywords in expected_sections.items():
        if not any(keyword.lower() in lowered for keyword in keywords):
            findings.append(
                Finding(
                    "warn",
                    "readme-missing-{}".format(section),
                    "README may be missing {}".format(section),
                    "No obvious {} section or keyword was found.".format(section),
                    path=relative,
                    recommendation="Add a short {} section for first-time readers.".format(section),
                )
            )

    if any(keyword in lowered for keyword in ("contributing", "贡献", "roadmap")):
        findings.append(
            Finding(
                "pass",
                "contribution-signal",
                "Contribution signal found",
                "README includes contribution or roadmap context.",
                path=relative,
            )
        )


def check_license(root: Path, findings: List[Finding]) -> None:
    license_file = find_first(root, ("LICENSE", "LICENSE.md", "COPYING"))
    if not license_file:
        findings.append(
            Finding(
                "fail",
                "missing-license",
                "License missing",
                "No LICENSE file was found.",
                recommendation="Choose a license before publishing publicly.",
            )
        )
        return

    text = read_text(license_file)
    license_name = detect_license(text)
    findings.append(
        Finding(
            "pass",
            "license-present",
            "License file found",
            "Detected license: {}.".format(license_name),
            path=relpath(root, license_file),
        )
    )


def check_gitignore(root: Path, findings: List[Finding]) -> None:
    gitignore = root / ".gitignore"
    if gitignore.exists():
        findings.append(
            Finding(
                "pass",
                "gitignore-present",
                ".gitignore found",
                "A .gitignore file exists.",
                path=".gitignore",
            )
        )
    else:
        findings.append(
            Finding(
                "warn",
                "missing-gitignore",
                ".gitignore missing",
                "No .gitignore file was found.",
                recommendation="Add ignores for generated files, dependencies, caches, and local env files.",
            )
        )


def check_package_metadata(root: Path, findings: List[Finding]) -> None:
    present = [name for name in PACKAGE_FILES if (root / name).exists()]
    if present:
        findings.append(
            Finding(
                "pass",
                "package-metadata",
                "Package metadata found",
                "Found: {}.".format(", ".join(sorted(present))),
            )
        )
    else:
        findings.append(
            Finding(
                "info",
                "no-package-metadata",
                "No common package metadata found",
                "This may be fine for documentation-only repositories.",
                recommendation="For code projects, add language-native metadata such as pyproject.toml or package.json.",
            )
        )


def check_file_hygiene(
    root: Path,
    files: Sequence[Path],
    findings: List[Finding],
    options: AuditOptions,
) -> None:
    large_files = [path for path in files if safe_size(path) > options.max_file_bytes]
    for path in large_files[:20]:
        findings.append(
            Finding(
                "warn",
                "large-file",
                "Large file found",
                "{} is larger than {} MB.".format(
                    relpath(root, path), round(options.max_file_bytes / 1024 / 1024, 2)
                ),
                path=relpath(root, path),
                recommendation="Use releases, Git LFS, or generated assets instead of committing large files.",
            )
        )

    risky_names = {".env", ".env.local", ".env.production", "id_rsa", "id_ed25519"}
    for path in files:
        if path.name in risky_names:
            findings.append(
                Finding(
                    "fail",
                    "risky-file-name",
                    "Risky file name found",
                    "A file named {} is commonly used for secrets.".format(path.name),
                    path=relpath(root, path),
                    recommendation="Remove real secret files and commit only safe examples such as .env.example.",
                )
            )

    placeholder_hits = []
    for path in files:
        if not is_text_file(path):
            continue
        text = read_text(path, limit=options.max_scan_bytes)
        match = PLACEHOLDER_RE.search(text)
        if match:
            placeholder_hits.append((path, line_number(text, match.start())))

    for path, line in placeholder_hits[:20]:
        findings.append(
            Finding(
                "warn",
                "placeholder-text",
                "Placeholder text found",
                "Placeholder or draft text was found.",
                path=relpath(root, path),
                line=line,
                recommendation="Replace placeholders with final docs or remove unfinished sections.",
            )
        )

    if not large_files and not placeholder_hits:
        findings.append(
            Finding(
                "pass",
                "file-hygiene",
                "Basic file hygiene looks clean",
                "No large files or obvious placeholder text were found.",
            )
        )


def check_sensitive_content(
    root: Path,
    files: Sequence[Path],
    findings: List[Finding],
    options: AuditOptions,
) -> None:
    hits: List[Finding] = []
    rules = default_secret_rules()
    extra_terms = tuple(term.lower() for term in options.extra_terms if term.strip())

    for path in files:
        if not is_text_file(path):
            continue
        text = read_text(path, limit=options.max_scan_bytes)
        relative = relpath(root, path)

        for rule in rules:
            match = rule.pattern.search(text)
            if match:
                hits.append(
                    Finding(
                        "fail",
                        rule.code,
                        rule.title,
                        "A secret-like pattern was detected.",
                        path=relative,
                        line=line_number(text, match.start()),
                        recommendation=rule.recommendation,
                    )
                )

        lowered = text.lower()
        for term in extra_terms:
            index = lowered.find(term)
            if index >= 0:
                hits.append(
                    Finding(
                        "fail",
                        "custom-sensitive-term",
                        "Custom sensitive term found",
                        "The custom term `{}` was found.".format(term),
                        path=relative,
                        line=line_number(text, index),
                        recommendation="Remove private names, internal domains, or project codenames before publishing.",
                    )
                )

    if hits:
        findings.extend(hits[:50])
        if len(hits) > 50:
            findings.append(
                Finding(
                    "info",
                    "truncated-sensitive-findings",
                    "Sensitive findings truncated",
                    "{} sensitive findings were found; only the first 50 are shown.".format(len(hits)),
                )
            )
    else:
        findings.append(
            Finding(
                "pass",
                "no-obvious-secrets",
                "No obvious secret-looking values found",
                "The default local scan did not find high-signal secret patterns.",
            )
        )


def check_todo_density(
    root: Path,
    files: Sequence[Path],
    findings: List[Finding],
    options: AuditOptions,
) -> None:
    hits = 0
    touched_paths = set()
    for path in files:
        if not is_text_file(path):
            continue
        text = read_text(path, limit=options.max_scan_bytes)
        matches = TODO_RE.findall(text)
        if matches:
            hits += len(matches)
            touched_paths.add(relpath(root, path))

    if hits > 25:
        findings.append(
            Finding(
                "warn",
                "many-todos",
                "Many TODO/FIXME markers found",
                "{} markers were found across {} files.".format(hits, len(touched_paths)),
                recommendation="Resolve or collect unfinished work into a public roadmap before release.",
            )
        )
    elif hits > 0:
        findings.append(
            Finding(
                "info",
                "some-todos",
                "TODO/FIXME markers found",
                "{} markers were found across {} files.".format(hits, len(touched_paths)),
            )
        )
    else:
        findings.append(
            Finding(
                "pass",
                "no-todos",
                "No TODO/FIXME markers found",
                "No common unfinished-work markers were detected.",
            )
        )


def check_git_status(root: Path, findings: List[Finding]) -> None:
    if not (root / ".git").exists():
        findings.append(
            Finding(
                "info",
                "not-git-repo",
                "Not a Git repository",
                "Git status was skipped because .git was not found.",
            )
        )
        return

    try:
        result = subprocess.run(
            ["git", "status", "--porcelain"],
            cwd=str(root),
            check=False,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
    except OSError:
        return

    if result.returncode != 0:
        findings.append(
            Finding(
                "info",
                "git-status-unavailable",
                "Git status unavailable",
                "Git returned an error while checking working tree status.",
            )
        )
    elif result.stdout.strip():
        findings.append(
            Finding(
                "warn",
                "dirty-working-tree",
                "Working tree has uncommitted changes",
                "Git status shows files that are not committed.",
                recommendation="Commit, stash, or intentionally leave local changes before publishing.",
            )
        )
    else:
        findings.append(
            Finding(
                "pass",
                "clean-working-tree",
                "Working tree is clean",
                "Git status reports no uncommitted changes.",
            )
        )


def find_first(root: Path, names: Sequence[str]) -> Optional[Path]:
    for name in names:
        path = root / name
        if path.exists():
            return path
    return None


def detect_license(text: str) -> str:
    lowered = text.lower()
    if "mit license" in lowered:
        return "MIT"
    if "apache license" in lowered:
        return "Apache"
    if "gnu general public license" in lowered:
        return "GPL"
    if "bsd" in lowered and "redistribution and use" in lowered:
        return "BSD"
    if "mozilla public license" in lowered:
        return "MPL"
    return "Unknown"


def is_text_file(path: Path) -> bool:
    if path.suffix.lower() in TEXT_EXTENSIONS or path.name in {
        ".gitignore",
        "LICENSE",
        "Makefile",
        "Dockerfile",
    }:
        return not looks_binary(path)
    return not looks_binary(path)


def looks_binary(path: Path) -> bool:
    try:
        chunk = path.read_bytes()[:2048]
    except OSError:
        return True
    return b"\0" in chunk


def read_text(path: Path, limit: Optional[int] = None) -> str:
    try:
        if limit is None:
            return path.read_text(encoding="utf-8", errors="ignore")
        with path.open("r", encoding="utf-8", errors="ignore") as handle:
            return handle.read(limit)
    except OSError:
        return ""


def relpath(root: Path, path: Path) -> str:
    try:
        return str(path.relative_to(root))
    except ValueError:
        return str(path)


def line_number(text: str, index: int) -> int:
    return text.count("\n", 0, index) + 1


def sort_findings(findings: Sequence[Finding]) -> List[Finding]:
    severity_order = {"fail": 0, "warn": 1, "info": 2, "pass": 3}
    return sorted(
        findings,
        key=lambda finding: (
            severity_order.get(finding.severity, 99),
            finding.path or "",
            finding.line or 0,
            finding.code,
        ),
    )
