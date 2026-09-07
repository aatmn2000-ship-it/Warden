"""Audit manifests, lockfiles, Dockerfiles and CI workflows for supply-chain risk.

Warden is offline by design in v0.1: it flags *hygiene* problems it can see
locally (unpinned versions, plaintext URLs, risky install hooks, unpinned
CI actions) rather than querying a vulnerability database.
"""
from __future__ import annotations

import json
import re
from os.path import basename

from ..models import Finding, ScanContext, Severity, load_toml

NAME = "dependencies"
DESCRIPTION = "Audit manifests, lockfiles, Dockerfiles and CI workflows"

INSTALL_HOOKS = ("preinstall", "install", "postinstall")
HOOK_DOWNLOAD_RE = re.compile(r"\bcurl\b|\bwget\b", re.IGNORECASE)
PIPE_TO_SHELL_RE = re.compile(r"\|\s*(ba)?sh\b|/dev/stdin", re.IGNORECASE)
SHA_PIN_RE = re.compile(r"^[0-9a-f]{40}$")
USES_RE = re.compile(r"uses:\s*([^\s@#]+)@([^\s#]+)")
RANGE_OP_RE = re.compile(r"(>=|<=|~=|!=|==|===|>|<|\^|~|\*)")


def _finding(check_id, severity, title, path, line, message, remediation="", snippet=""):
    return Finding(
        scanner=NAME, check_id=check_id, severity=severity, title=title,
        path=path, line=line, snippet=snippet[:220] if snippet else "",
        message=message, remediation=remediation,
    )


def _parse_package_json(ctx, rel, text, findings):
    try:
        data = json.loads(text)
    except ValueError as exc:
        findings.append(_finding("manifest-parse-error", Severity.INFO,
            "Could not parse package.json", rel, None,
            f"package.json is not valid JSON ({exc}); dependency checks skipped for it.",
            "Fix the JSON syntax so tooling can audit it."))
        return None
    if not isinstance(data, dict):
        return None
    deps: dict[str, str] = {}
    for section in ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies"):
        section_deps = data.get(section)
        if isinstance(section_deps, dict):
            deps.update({k: str(v) for k, v in section_deps.items()})
    for dep, spec in sorted(deps.items()):
        spec = spec.strip()
        if not spec or spec in ("*", "latest", "x", "next"):
            findings.append(_finding("unpinned-dependency", Severity.MEDIUM,
                f"Unpinned dependency: {dep}", rel, None,
                f"npm dependency {dep!r} uses {spec or 'an empty version'} and can shift under you.",
                "Pin to an exact version or a tight range and commit a lockfile."))
        elif spec.startswith("http://"):
            findings.append(_finding("plaintext-dependency-url", Severity.HIGH,
                f"Plaintext dependency URL: {dep}", rel, None,
                f"npm dependency {dep!r} is fetched over plaintext HTTP.",
                "Use https:// or a registry tarball URL."))
        elif spec.startswith("git+http://"):
            findings.append(_finding("plaintext-dependency-url", Severity.HIGH,
                f"Plaintext git dependency: {dep}", rel, None,
                f"npm dependency {dep!r} is cloned over unauthenticated git+http.",
                "Use git+https:// with a pinned commit, or a published version."))
        elif spec.startswith("file:"):
            findings.append(_finding("local-file-dependency", Severity.INFO,
                f"Local file dependency: {dep}", rel, None,
                f"npm dependency {dep!r} points at a local path ({spec}).",
                "Publish it or vendor it explicitly if collaborators need it."))
    scripts = data.get("scripts")
    if isinstance(scripts, dict):
        for hook in INSTALL_HOOKS:
            cmd = scripts.get(hook)
            if isinstance(cmd, str) and HOOK_DOWNLOAD_RE.search(cmd):
                findings.append(_finding("risky-install-hook", Severity.HIGH,
                    f"Install hook downloads code: {hook}", rel, None,
                    f"package.json {hook!r} hook runs a downloader ({cmd.strip()[:120]}).",
                    "Avoid network fetches in install hooks; they run automatically on install.",
                    snippet=cmd.strip()))
    return {"manifest": rel, "ecosystem": "npm", "dependencies": len(deps)}


def _parse_requirements(ctx, rel, text, findings):
    count = 0
    for lineno, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith(("-e", "--editable")):
            findings.append(_finding("editable-install", Severity.INFO,
                "Editable install in requirements", rel, lineno,
                f"Editable/local install: {line[:120]}.",
                "Prefer pinned releases for reproducible installs.", snippet=line))
            continue
        if line.startswith(("-r", "--requirement", "-c", "--constraint",
                             "-f", "--find-links", "-i", "--index-url",
                             "--extra-index-url", "--trusted-host")):
            if "http://" in line and "localhost" not in line and "127.0.0.1" not in line:
                findings.append(_finding("plaintext-index-url", Severity.HIGH,
                    "Plaintext package index URL", rel, lineno,
                    "A pip index/find-links URL uses plaintext HTTP.",
                    "Use https:// index URLs.", snippet=line))
            continue
        if line.startswith("-"):
            continue
        req = re.split(r";", line, 1)[0].strip()
        req = re.sub(r"\[.*?\]", "", req).strip()
        if not req:
            continue
        count += 1
        if req.startswith(("http://", "https://", "git+", "hg+", "svn+", "bzr+")):
            sev = Severity.HIGH if req.startswith(("http://", "git+http://")) else Severity.MEDIUM
            findings.append(_finding("vcs-url-dependency", sev,
                "URL/VCS dependency in requirements", rel, lineno,
                f"Direct URL dependency: {req[:120]}.",
                "Pin VCS dependencies to a full commit hash; prefer releases.", snippet=line))
            continue
        name = re.split(r"[<>=!~\s]", req, 1)[0]
        if "==" in req or "===" in req:
            continue  # strictly pinned
        if RANGE_OP_RE.search(req):
            findings.append(_finding("unpinned-dependency", Severity.LOW,
                f"Loosely pinned requirement: {name}", rel, lineno,
                f"{name!r} uses a range, not an exact pin ({req[:80]}).",
                "Compile requirements (pip-compile) to exact pins.", snippet=line))
        else:
            findings.append(_finding("unpinned-dependency", Severity.MEDIUM,
                f"Unpinned requirement: {name}", rel, lineno,
                f"{name!r} has no version constraint.",
                "Pin to an exact version (name==x.y.z).", snippet=line))
    return {"manifest": rel, "ecosystem": "pip", "dependencies": count}


def _toml_deps(data):
    """Yield (name, spec) pairs from pyproject (PEP 621 + Poetry) or Cargo files."""
    deps: list[tuple[str, str]] = []
    project = data.get("project", {})
    if isinstance(project, dict):
        for item in project.get("dependencies", []) or []:
            if isinstance(item, str):
                parts = re.split(r"\s*([<>=!~]+)\s*", item.strip(), maxsplit=1)
                deps.append((parts[0], parts[1] + parts[2] if len(parts) > 2 else ""))
    poetry = data.get("tool", {}).get("poetry", {}).get("dependencies", {})
    if isinstance(poetry, dict):
        for dep, spec in poetry.items():
            if dep.lower() == "python":
                continue
            if isinstance(spec, str):
                deps.append((dep, spec))
            elif isinstance(spec, dict):
                deps.append((dep, json.dumps(spec, sort_keys=True)))
    cargo = data.get("dependencies", {})
    if isinstance(cargo, dict):
        for dep, spec in cargo.items():
            if isinstance(spec, str):
                deps.append((dep, spec))
            elif isinstance(spec, dict):
                deps.append((dep, json.dumps(spec, sort_keys=True)))
    return deps


def _parse_pyproject(ctx, rel, text, findings):
    data = load_toml(ctx.root / rel)
    if not data:
        return {"manifest": rel, "ecosystem": "python", "dependencies": 0}
    deps = _toml_deps(data)
    deps = [(n, s) for n, s in deps if n]  # keep pyproject-sourced ones
    for dep, spec in sorted(set(deps)):
        spec = spec.strip()
        if not spec or spec == "*":
            findings.append(_finding("unpinned-dependency", Severity.MEDIUM,
                f"Unpinned dependency: {dep}", rel, None,
                f"Python dependency {dep!r} has no version constraint.",
                "Add a version constraint and commit a lockfile."))
        elif "http://" in spec and "localhost" not in spec:
            findings.append(_finding("plaintext-dependency-url", Severity.HIGH,
                f"Plaintext dependency URL: {dep}", rel, None,
                f"Dependency {dep!r} references a plaintext URL.",
                "Use https:// URLs.", snippet=spec))
    return {"manifest": rel, "ecosystem": "python", "dependencies": len(deps)}


def _parse_cargo_toml(ctx, rel, text, findings):
    data = load_toml(ctx.root / rel)
    if not data:
        return {"manifest": rel, "ecosystem": "cargo", "dependencies": 0}
    deps = _toml_deps(data)
    for dep, spec in sorted(set(deps)):
        spec = spec.strip()
        if not spec or spec == "*":
            findings.append(_finding("unpinned-dependency", Severity.MEDIUM,
                f"Unpinned dependency: {dep}", rel, None,
                f"Cargo dependency {dep!r} has no version constraint.",
                "Add a version requirement and commit Cargo.lock."))
        elif "http://" in spec and "localhost" not in spec:
            findings.append(_finding("plaintext-dependency-url", Severity.HIGH,
                f"Plaintext dependency URL: {dep}", rel, None,
                f"Dependency {dep!r} references a plaintext URL.",
                "Use https:// git URLs.", snippet=spec))
    return {"manifest": rel, "ecosystem": "cargo", "dependencies": len(deps)}


def _parse_go_mod(ctx, rel, text, findings):
    requires = re.findall(r"^\s*[\w.\-+/\[\]]+\s+v[^\s]+\s*(?://.*)?$", text, re.MULTILINE)
    count = len(requires)
    replaces = re.findall(r"(?m)^\s*replace\s+.+$", text)
    if replaces:
        findings.append(_finding("go-replace-directive", Severity.INFO,
            f"{len(replaces)} go.mod replace directive(s)", rel, None,
            "replace directives override module resolution; review them for hijack risk.",
            "Remove replace directives before release, or pin them carefully."))
    go_ver = re.search(r"(?m)^\s*go\s+(\d+)\.(\d+)", text)
    if go_ver and (int(go_ver.group(1)), int(go_ver.group(2))) < (1, 21):
        findings.append(_finding("outdated-toolchain", Severity.LOW,
            f"Old Go toolchain: {go_ver.group(1)}.{go_ver.group(2)}", rel, None,
            "The go directive targets an old Go release missing security fixes.",
            "Upgrade to a supported Go toolchain."))
    return {"manifest": rel, "ecosystem": "go", "dependencies": count}


def _parse_gemfile(ctx, rel, text, findings):
    count = 0
    for lineno, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("source") and "http://" in line:
            findings.append(_finding("plaintext-index-url", Severity.HIGH,
                "Plaintext gem source", rel, lineno,
                "Gemfile source uses plaintext HTTP.",
                "Use https://rubygems.org.", snippet=line))
            continue
        gem = re.match(r"""gem\s+['"]([^'"]+)['"]\s*(?:,\s*(.*))?$""", line)
        if not gem:
            continue
        count += 1
        name, rest = gem.group(1), (gem.group(2) or "").strip()
        if "http://" in rest and "localhost" not in rest:
            findings.append(_finding("plaintext-dependency-url", Severity.HIGH,
                f"Plaintext gem URL: {name}", rel, lineno,
                f"Gem {name!r} references a plaintext URL.",
                "Use https:// git URLs.", snippet=line))
        elif not rest:
            findings.append(_finding("unpinned-dependency", Severity.MEDIUM,
                f"Unpinned gem: {name}", rel, lineno,
                f"Gem {name!r} has no version constraint.",
                "Add a pessimistic constraint (\"~> x.y\") and commit Gemfile.lock.",
                snippet=line))
    return {"manifest": rel, "ecosystem": "bundler", "dependencies": count}


def _parse_composer_json(ctx, rel, text, findings):
    try:
        data = json.loads(text)
    except ValueError:
        findings.append(_finding("manifest-parse-error", Severity.INFO,
            "Could not parse composer.json", rel, None,
            "composer.json is not valid JSON; dependency checks skipped for it.",
            "Fix the JSON syntax."))
        return None
    if not isinstance(data, dict):
        return None
    deps: dict[str, str] = {}
    for section in ("require", "require-dev"):
        section_deps = data.get(section)
        if isinstance(section_deps, dict):
            deps.update({k: str(v) for k, v in section_deps.items() if not k.startswith("php")})
    for dep, spec in sorted(deps.items()):
        spec = spec.strip()
        if spec == "*":
            findings.append(_finding("unpinned-dependency", Severity.MEDIUM,
                f"Unpinned dependency: {dep}", rel, None,
                f"Composer dependency {dep!r} uses '*'.",
                "Constrain to a compatible release (^x.y) and commit composer.lock."))
        elif spec.startswith("dev-"):
            findings.append(_finding("dev-branch-dependency", Severity.LOW,
                f"Dev-branch dependency: {dep}", rel, None,
                f"Composer dependency {dep!r} tracks {spec}.",
                "Prefer tagged releases."))
    return {"manifest": rel, "ecosystem": "composer", "dependencies": len(deps)}


def _parse_pom_xml(ctx, rel, text, findings):
    count = len(re.findall(r"<dependency\s*>", text))
    for match in re.finditer(r"<url>\s*(http://[^<\s]+)", text):
        findings.append(_finding("plaintext-repository-url", Severity.HIGH,
            "Plaintext Maven repository URL", rel, None,
            f"Repository URL uses plaintext HTTP ({match.group(1)[:100]}).",
            "Use https:// repository URLs."))
    if re.search(r"<version>\s*(LATEST|RELEASE)\s*</version>", text):
        findings.append(_finding("unpinned-dependency", Severity.MEDIUM,
            "Floating Maven meta-version", rel, None,
            "A dependency uses LATEST/RELEASE, which shifts under you.",
            "Pin to an explicit version."))
    return {"manifest": rel, "ecosystem": "maven", "dependencies": count}


def _parse_build_gradle(ctx, rel, text, findings):
    count = len(re.findall(r"(?m)^\s*(implementation|api|compileOnly|runtimeOnly|testImplementation)\b", text))
    for lineno, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if re.search(r"""['"][^'"]+:[^'"]*:(?:[^'"]*\+|latest[^'"]*)['"]""", line, re.IGNORECASE):
            findings.append(_finding("unpinned-dependency", Severity.MEDIUM,
                "Dynamic Gradle version (+/latest)", rel, lineno,
                "A dependency uses a dynamic version that shifts under you.",
                "Pin to an explicit version and use dependency locking.", snippet=line))
        if re.search(r"""url\s+['"]http://""", line) and "localhost" not in line:
            findings.append(_finding("plaintext-repository-url", Severity.HIGH,
                "Plaintext Maven repository URL", rel, lineno,
                "A repository URL uses plaintext HTTP.",
                "Use https:// repository URLs.", snippet=line))
    return {"manifest": rel, "ecosystem": "gradle", "dependencies": count}


def _parse_dockerfile(ctx, rel, text, findings):
    images = 0
    has_user = False
    for lineno, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        from_match = re.match(r"FROM\s+(\S+)(?:\s+AS\s+\S+)?", line, re.IGNORECASE)
        if from_match:
            images += 1
            image = from_match.group(1)
            if image.lower() != "scratch" and (":" not in image or image.endswith(":latest")):
                findings.append(_finding("unpinned-base-image", Severity.MEDIUM,
                    f"Unpinned base image: {image}", rel, lineno,
                    f"Dockerfile base image {image!r} floats (implicit :latest).",
                    "Pin to an immutable tag or digest (image:tag@sha256:...).",
                    snippet=line))
            continue
        if re.match(r"USER\s+", line, re.IGNORECASE):
            has_user = True
        if re.match(r"ADD\s+http://", line, re.IGNORECASE):
            findings.append(_finding("docker-add-remote", Severity.LOW,
                "ADD fetches a remote URL", rel, lineno,
                "ADD with a remote URL fetches at build time without verification.",
                "Use COPY for local files; curl with checksum verification for remote ones.",
                snippet=line))
        if re.match(r"RUN\s+", line, re.IGNORECASE) and HOOK_DOWNLOAD_RE.search(line) and PIPE_TO_SHELL_RE.search(line):
            findings.append(_finding("pipe-to-shell", Severity.HIGH,
                "curl|sh pipe in Docker build", rel, lineno,
                "A RUN step pipes a download straight into a shell.",
                "Download, verify a checksum/signature, then execute.", snippet=line))
    if images and not has_user:
        findings.append(_finding("docker-no-user", Severity.INFO,
            "No USER instruction (runs as root)", rel, None,
            "The image has no USER instruction, so processes run as root.",
            "Add a non-root USER for the final stage."))
    return {"manifest": rel, "ecosystem": "docker", "dependencies": images}


def _parse_workflow(ctx, rel, text, findings):
    actions = 0
    for lineno, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        uses = USES_RE.search(line)
        if uses:
            actions += 1
            action, ref = uses.group(1), uses.group(2).strip().strip("'\"")
            if SHA_PIN_RE.match(ref):
                continue
            if ref.lower() in ("main", "master", "latest", "develop"):
                findings.append(_finding("unpinned-action-branch", Severity.MEDIUM,
                    f"Action pinned to branch: {action}@{ref}", rel, lineno,
                    f"Workflow uses {action}@{ref}, which can change at any time.",
                    "Pin third-party actions to a full commit SHA.", snippet=line))
            else:
                findings.append(_finding("unpinned-action-tag", Severity.LOW,
                    f"Action pinned to mutable tag: {action}@{ref}", rel, lineno,
                    f"Workflow uses {action}@{ref}; tags can be moved.",
                    "Pin third-party actions to a full commit SHA.", snippet=line))
        if re.search(r"\bpull_request_target\b", line):
            findings.append(_finding("pull-request-target", Severity.MEDIUM,
                "pull_request_target trigger", rel, lineno,
                "pull_request_target runs in the base repo context and is risky with checkouts.",
                "Avoid checking out untrusted PR code under pull_request_target.", snippet=line))
        if HOOK_DOWNLOAD_RE.search(line) and PIPE_TO_SHELL_RE.search(line):
            findings.append(_finding("pipe-to-shell", Severity.HIGH,
                "curl|sh pipe in workflow", rel, lineno,
                "A workflow step pipes a download straight into a shell.",
                "Verify checksums/signatures before executing downloads.", snippet=line))
    return {"manifest": rel, "ecosystem": "github-actions", "dependencies": actions}


def _is_requirements_file(rel: str) -> bool:
    base = basename(rel).lower()
    return base == "requirements.txt" or (
        base.startswith("requirements") and base.endswith(".txt")
    ) or (rel.lower().startswith("requirements/") and base.endswith(".txt"))


def _is_dockerfile(rel: str) -> bool:
    base = basename(rel)
    return base == "Dockerfile" or base.startswith("Dockerfile.")


def _is_workflow(rel: str) -> bool:
    lowered = rel.lower()
    return lowered.startswith(".github/workflows/") and lowered.endswith((".yml", ".yaml"))


def run(ctx: ScanContext) -> list[Finding]:
    findings: list[Finding] = []
    summary: list[dict] = []

    def handle(rel: str, parser) -> None:
        text = ctx.read_text(rel)
        if text is None:
            return
        try:
            entry = parser(ctx, rel, text, findings)
        except Exception as exc:  # never let one manifest kill the scan
            findings.append(_finding("manifest-parse-error", Severity.INFO,
                f"Could not audit {basename(rel)}", rel, None,
                f"Skipped {rel}: {exc}.", "Check the file syntax."))
            return
        if entry:
            summary.append(entry)

    for rel in ctx.all_files:
        base = basename(rel).lower()
        if base == "package.json":
            handle(rel, _parse_package_json)
        elif _is_requirements_file(rel):
            handle(rel, _parse_requirements)
        elif base == "pyproject.toml":
            handle(rel, _parse_pyproject)
        elif base == "cargo.toml":
            handle(rel, _parse_cargo_toml)
        elif base == "go.mod":
            handle(rel, _parse_go_mod)
        elif base == "gemfile":
            handle(rel, _parse_gemfile)
        elif base == "composer.json":
            handle(rel, _parse_composer_json)
        elif base == "pom.xml":
            handle(rel, _parse_pom_xml)
        elif base in ("build.gradle", "build.gradle.kts"):
            handle(rel, _parse_build_gradle)
        elif _is_dockerfile(rel):
            handle(rel, _parse_dockerfile)
        elif _is_workflow(rel):
            handle(rel, _parse_workflow)

    # setup.py / setup.cfg without a modern manifest: limited visibility note
    basenames = {basename(rel).lower() for rel in ctx.all_files}
    ecosystems = {entry["ecosystem"] for entry in summary}
    if ("setup.py" in basenames or "setup.cfg" in basenames) and "python" not in ecosystems and "pip" not in ecosystems:
        rel = next((r for r in ctx.all_files if basename(r).lower() in ("setup.py", "setup.cfg")), "setup.py")
        findings.append(_finding("legacy-python-packaging", Severity.INFO,
            "Legacy Python packaging only", rel, None,
            "Only setup.py/setup.cfg found; dependency pins could not be fully audited.",
            "Add a pyproject.toml and a lockfile (pip-compile, poetry, uv)."))

    ctx.extras["dependencies"] = summary
    return findings
