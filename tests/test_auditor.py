import tempfile
import unittest
from pathlib import Path

from oss_repo_auditor import AuditOptions, audit_repository


class AuditorTests(unittest.TestCase):
    def test_healthy_repository_scores_high(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "README.md").write_text(
                "\n".join(
                    [
                        "# Demo",
                        "",
                        "This repository demonstrates a small open-source tool.",
                        "",
                        "## Install",
                        "Run the package with Python.",
                        "",
                        "## Usage",
                        "Use the CLI against a local repository.",
                        "",
                        "## Roadmap",
                        "The project welcomes focused improvements.",
                        "",
                        "## License",
                        "MIT.",
                        "",
                        "Extra context. " * 80,
                    ]
                ),
                encoding="utf-8",
            )
            (root / "LICENSE").write_text("MIT License\n", encoding="utf-8")
            (root / ".gitignore").write_text(".env\n__pycache__/\n", encoding="utf-8")
            (root / "pyproject.toml").write_text("[project]\nname='demo'\n", encoding="utf-8")

            report = audit_repository(root)

            self.assertGreaterEqual(report.score, 90)
            self.assertFalse(report.has_failures)

    def test_detects_missing_license_and_secret_assignment(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            secret_name = "OPENAI" + "_API_KEY"
            (root / "README.md").write_text(
                "# Demo\n\nInstall and usage notes.\nLicense pending.\n" + ("Details. " * 100),
                encoding="utf-8",
            )
            (root / "config.py").write_text(
                "{}='replace-with-env-value'\n".format(secret_name),
                encoding="utf-8",
            )

            report = audit_repository(root)
            codes = {finding.code for finding in report.findings}

            self.assertTrue(report.has_failures)
            self.assertIn("missing-license", codes)
            self.assertIn("env-assignment", codes)

    def test_extra_terms_are_case_insensitive(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "README.md").write_text("hello project\n", encoding="utf-8")
            (root / "notes.md").write_text("This mentions AlphaCodename once.\n", encoding="utf-8")

            report = audit_repository(root, AuditOptions(extra_terms=("alphacodename",)))
            codes = {finding.code for finding in report.findings}

            self.assertIn("custom-sensitive-term", codes)


if __name__ == "__main__":
    unittest.main()
