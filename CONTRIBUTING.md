# Contributing

Thanks for considering a contribution. This project is intentionally small, so the best contributions are focused and easy to review.

## Good first contributions

- Add a high-signal repository check with a low false-positive rate
- Improve the Markdown report format
- Add examples for common release workflows
- Improve tests around edge cases
- Clarify bilingual documentation

## Development setup

```bash
python3 -m pip install -e .
python3 -m unittest discover -s tests
```

Run a local audit:

```bash
oss-repo-auditor . --out audit-report.md
```

## Contribution principles

- Prefer standard-library Python unless a dependency clearly earns its weight
- Keep findings actionable and human-readable
- Avoid checks that create noisy false positives for normal repositories
- Add tests for every new check
- Keep examples generic and safe to publish

## Pull request checklist

- Tests pass locally
- New behavior is documented in README or examples
- Findings include a recommendation when the next step is not obvious
- No real credentials, private endpoints, or personal paths are included
