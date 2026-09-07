"""Check project health: docs, license, CI, tests, lockfiles and activity."""
from __future__ import annotations

import json
from datetime import datetime, timezone
from os.path import basename

from ..models import Finding, ScanContext, Severity

NAME = "health"
DESCRIPTION = "Check project health: docs, license, CI, tests, lockfiles, activity"

CI_BASENAMES = {
    ".gitlab-ci.yml", "jenkinsfile", ".travis.yml", "azure-pipelines.yml",
    "buildspec.yml", "circleci-config.yml", ".drone.yml", "bitbucket-pipelines.yml",
}
TEST_DIR_BASENAMES = {"tests", "test", "__tests__", "spec", "specs", "e2e", "testing"}


def _parse_date(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        parsed = datetime.fromisoformat(value)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def run(ctx: ScanContext) -> list[Finding]:
    findings: list[Finding] = []
    checks: list[dict] = []

    def check(name: str, passed: bool, detail: str = "",
              finding: Finding | None = None) -> None:
        checks.append({"check": name, "passed": bool(passed), "detail": detail})
        if not passed and finding is not None:
            findings.append(finding)

    def miss(check_id, severity, title, message, remediation=""):
        return Finding(scanner=NAME, check_id=check_id, severity=severity,
                       title=title, message=message, remediation=remediation)

    root_files = {rel for rel in ctx.all_files if "/" not in rel}
    lower_roots = {rel.lower() for rel in root_files}
    basenames = {basename(rel).lower() for rel in ctx.all_files}
    manifests = {rel.lower() for rel in ctx.all_files}

    has_readme = any(name.startswith("readme") for name in lower_roots)
    check("README present", has_readme,
          "project has a README" if has_readme else "no README file at the repo root",
          miss("missing-readme", Severity.MEDIUM, "No README file",
               "The repository has no README at its root.",
               "Add a README describing what the project does and how to use it."))

    has_license = any(name.startswith(("license", "licence", "copying")) for name in lower_roots)
    check("License file present", has_license,
          "project declares a license file" if has_license else "no LICENSE file found",
          miss("missing-license", Severity.LOW, "No license file",
               "The repository has no license file.",
               "Add a LICENSE so others know how they may use the code."))

    has_gitignore = ".gitignore" in basenames
    check(".gitignore present", has_gitignore,
          ".gitignore found" if has_gitignore else "no .gitignore found",
          miss("missing-gitignore", Severity.LOW, "No .gitignore file",
               "The repository has no .gitignore; secrets and junk slip in easily.",
               "Add a .gitignore covering secrets, caches and OS/editor files."))

    has_ci = (
        any(rel.startswith(".github/workflows/") and rel.endswith((".yml", ".yaml"))
            for rel in manifests)
        or bool(basenames & CI_BASENAMES)
        or ".circleci/config.yml" in manifests
    )
    check("CI configuration present", has_ci,
          "CI configuration detected" if has_ci else "no CI configuration detected",
          miss("missing-ci", Severity.LOW, "No CI configuration detected",
               "No CI configuration was found (GitHub Actions, GitLab CI, etc.).",
               "Add CI to test and lint every change."))

    has_tests = any(
        part in TEST_DIR_BASENAMES
        for rel in ctx.all_files for part in rel.lower().split("/")[:-1]
    ) or any(
        name.startswith("test_") or name.endswith(("_test.py", "_test.go", ".test.js",
                                                   ".test.ts", ".spec.js", ".spec.ts"))
        for name in basenames
    )
    check("Tests present", has_tests,
          "test files/directories detected" if has_tests else "no tests detected",
          miss("missing-tests", Severity.INFO, "No tests detected",
               "No test files or directories were found.",
               "Add automated tests to guard against regressions."))

    has_contributing = any(name.startswith("contributing") for name in lower_roots)
    check("Contributing guide present", has_contributing,
          "CONTRIBUTING found" if has_contributing else "no CONTRIBUTING guide",
          miss("missing-contributing", Severity.INFO, "No contributing guide",
               "There is no CONTRIBUTING guide for new contributors.",
               "Document how to set up, test and submit changes."))

    # Lockfiles: pair each manifest family with its lockfile.
    lock_pairs = [
        ("package.json", ("package-lock.json", "yarn.lock", "pnpm-lock.yaml", "bun.lockb"), Severity.LOW),
        ("go.mod", ("go.sum",), Severity.LOW),
        ("cargo.toml", ("cargo.lock",), Severity.INFO),
        ("composer.json", ("composer.lock",), Severity.INFO),
        ("gemfile", ("gemfile.lock",), Severity.INFO),
        ("pyproject.toml", ("poetry.lock", "pdm.lock", "uv.lock"), Severity.INFO),
        ("pipfile", ("pipfile.lock",), Severity.LOW),
    ]
    for manifest, locks, severity in lock_pairs:
        if manifest in basenames:
            locked = bool(basenames & set(locks))
            check(f"Lockfile for {manifest}", locked,
                  f"{manifest} has a lockfile" if locked else
                  f"{manifest} present without {', '.join(locks)}",
                  miss("missing-lockfile", severity, f"No lockfile for {manifest}",
                       f"{manifest} is present but no lockfile ({', '.join(locks)}) was found.",
                       "Commit a lockfile for reproducible installs."))

    # Manifest description fields.
    for rel in ctx.all_files:
        if basename(rel).lower() == "package.json":
            try:
                data = json.loads((ctx.root / rel).read_text())
                described = bool(isinstance(data, dict) and str(data.get("description", "")).strip())
            except (OSError, ValueError):
                described = True  # parse errors are reported by the dependencies scanner
            check("package.json has a description", described,
                  "package.json describes the project" if described else
                  "package.json has no description",
                  miss("missing-description", Severity.INFO, "package.json has no description",
                       "package.json has no description field.",
                       "Add a one-line description."))
            break

    # Activity signals from git metadata.
    git = ctx.git or {}
    last_commit = (git.get("last_commit") or {}).get("date")
    last_date = _parse_date(last_commit)
    if last_date is not None:
        age_days = (datetime.now(timezone.utc) - last_date).days
        active = age_days <= 365
        check("Recently active", active,
              f"last commit {age_days} day(s) ago" if active else
              f"last commit {age_days} day(s) ago (stale)",
              miss("stale-repository", Severity.LOW, "Repository looks inactive",
                   f"The last commit was {age_days} days ago.",
                   "Archive the repo if abandoned, or confirm it is still maintained."))
    commit_count = git.get("commit_count")
    if isinstance(commit_count, int):
        substantial = commit_count >= 5
        check("Substantial history", substantial,
              f"{commit_count} commit(s)" if substantial else f"only {commit_count} commit(s)",
              miss("tiny-history", Severity.INFO, "Very few commits",
                   f"The repository has only {commit_count} commit(s).",
                   "Not a problem for new projects — just context."))
    contributors = git.get("contributors")
    if isinstance(contributors, list) and contributors:
        solo = len(contributors) == 1
        check("Multiple contributors", not solo,
              f"{len(contributors)} contributor(s)" if not solo else "single contributor",
              miss("single-contributor", Severity.INFO, "Single contributor",
                   "Only one contributor was found in git history.",
                   "Not a problem for new projects — just context."))

    ctx.extras["health"] = checks
    return findings
