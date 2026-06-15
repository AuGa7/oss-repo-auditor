# oss-repo-auditor

[![Python](https://img.shields.io/badge/python-3.9%2B-3776AB)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-black)](LICENSE)

A tiny, no-dependency CLI that audits a local repository before you publish it.

一个轻量、零依赖的本地命令行工具，用来在开源前快速检查仓库是否“能见人”：README 是否清楚、License 是否存在、是否有疑似密钥或本地路径、是否混入大文件、占位内容和未完成痕迹。

## Why this exists

Open sourcing a project is rarely just `git push public`. A useful repository needs enough context for strangers to understand, run, trust, and contribute to it.

很多项目不是代码不行，而是发布前少了一次整理：

- README 只有一句话，别人不知道项目解决什么问题
- 忘了加 License，别人不敢复用
- `.env`、本机路径、临时文件或大文件混进仓库
- 示例、安装方式、使用方式不清楚
- AI 辅助生成的内容还停留在草稿状态

`oss-repo-auditor` is a first-pass checklist that turns those issues into a readable Markdown report.

## What it checks

| Area | Checks |
| --- | --- |
| Documentation | README presence, length, install/usage/license/contributing signals |
| Licensing | License file presence and common license detection |
| Hygiene | `.gitignore`, package metadata, large files, generated folders |
| Leak risk | Secret-looking assignments, private keys, tokens, local machine paths |
| Draft quality | Draft phrases and unfinished-work markers |
| Git state | Dirty working tree warning when auditing a Git repo |

It does not upload your code, call external APIs, or send telemetry. Everything runs locally.

它不会上传你的代码，不需要网络，也不会做遥测；只读取你指定的本地目录并生成报告。

## Install

From a local checkout:

```bash
python3 -m pip install -e .
```

Or run without installing:

```bash
PYTHONPATH=src python3 -m oss_repo_auditor /path/to/repo --out audit-report.md
```

## Usage

Audit the current repository:

```bash
oss-repo-auditor . --out audit-report.md
```

Use strict mode in CI. It exits with code `1` when fail-level findings exist:

```bash
oss-repo-auditor . --strict
```

Add your own sensitive terms for a one-off scan:

```bash
oss-repo-auditor . --extra-term internal-domain.example --extra-term project-codename
```

Output JSON for automation:

```bash
oss-repo-auditor . --format json --out audit-report.json
```

## Showcase

Example terminal output:

```text
oss-repo-auditor checked 42 files
score: 91/100
pass: 7  warn: 2  fail: 0  info: 1
report: audit-report.md
```

Example Markdown report:

```markdown
# Repository Readiness Report

Score: 91/100

## Warnings

- README could explain installation more clearly.
- 12 TODO/FIXME markers found across the repository.

## Passed Checks

- README exists and has meaningful content.
- LICENSE file detected: MIT.
- No obvious secret-looking values were found.
```

## Philosophy

This tool is intentionally small:

- zero runtime dependencies
- readable Python standard-library code
- useful defaults, but easy to extend
- conservative findings instead of noisy “security theater”

它不是专业安全扫描器的替代品，而是开源前的第一道人工友好检查。目标是帮维护者更快发现“发布出去会尴尬或危险”的问题。

## Development

Run tests:

```bash
python3 -m unittest discover -s tests
```

Run the CLI from source:

```bash
PYTHONPATH=src python3 -m oss_repo_auditor . --out examples/local-report.md
```

Useful companion docs:

- [Contributing guide](CONTRIBUTING.md)
- [Security policy](SECURITY.md)
- [中文开源发布前检查清单](docs/open-source-release-checklist.zh-CN.md)
- [GitHub Action example](examples/github-action.yml)

## Roadmap

- Add SARIF output for GitHub code scanning
- Add templates for release-readiness checklists
- Add language-specific checks for Node, Python, Go, and Rust projects
- Add a GitHub Action wrapper

## License

MIT License. See [LICENSE](LICENSE).
