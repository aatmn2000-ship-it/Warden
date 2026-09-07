"""Detect risky code patterns: eval, shell execution, weak crypto, debug leftovers."""
from __future__ import annotations

import re
from os.path import splitext

from ..models import Finding, ScanContext, Severity

NAME = "patterns"
DESCRIPTION = "Detect risky code patterns (eval, shell exec, weak crypto, debug code)"

PY = {".py"}
JS = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue", ".svelte"}
GO = {".go"}
RUBY = {".rb"}
PHP = {".php"}
JVM = {".java", ".kt", ".kts", ".scala"}
C_LIKE = {".c", ".h", ".cpp", ".hpp", ".cc", ".rs", ".swift", ".cs", ".m", ".mm"}
CODE = PY | JS | GO | RUBY | PHP | JVM | C_LIKE

# (check_id, title, severity, extensions|None=all text, regex, message, remediation, cap/file)
_RULES: list[tuple] = [
    ("py-eval-exec", "Use of eval()/exec()", Severity.HIGH, PY,  # warden:ignore -- rule metadata, not real usage
     r"\b(eval|exec)\s*\(",
     "Dynamic code execution can run attacker-controlled code.",
     "Avoid eval/exec; use safe parsers (ast.literal_eval, JSON) or a dispatch table.",
     5),
    ("py-subprocess-shell", "subprocess with shell=True", Severity.HIGH, PY,  # warden:ignore -- rule metadata, not real usage
     r"shell\s*=\s*True",
     "shell=True with untrusted input enables command injection.",  # warden:ignore -- rule metadata, not real usage
     "Use shell=False with an argument list, or shlex.quote() if a shell is required.",
     5),
    ("py-os-system", "os.system() call", Severity.MEDIUM, PY,  # warden:ignore -- rule metadata, not real usage
     r"\bos\.system\s*\(",
     "os.system() invokes a shell and is injection-prone.",  # warden:ignore -- rule metadata, not real usage
     "Use subprocess.run([...]) with shell=False instead.",
     5),
    ("py-pickle-load", "Unsafe pickle deserialization", Severity.MEDIUM, PY,
     r"\bpickle\.loads?\s*\(",
     "Unpickling untrusted data can execute arbitrary code.",
     "Use JSON or another safe format for untrusted data.",
     5),
    ("py-yaml-load", "Unsafe yaml.load()", Severity.MEDIUM, PY,  # warden:ignore -- rule metadata, not real usage
     r"\byaml\.load\s*\(",
     "yaml.load() without a safe Loader can execute arbitrary code.",  # warden:ignore -- rule metadata, not real usage
     "Use yaml.safe_load() instead.",
     5),
    ("py-requests-no-verify", "TLS verification disabled", Severity.MEDIUM, PY,
     r"verify\s*=\s*False",
     "Disabling TLS verification exposes traffic to interception.",
     "Keep verification enabled; pin a CA bundle if needed.",
     5),
    ("py-weak-hash", "Weak hash (MD5/SHA1)", Severity.LOW, PY,
     r"\bhashlib\.(md5|sha1)\s*\(",
     "MD5 and SHA1 are broken for security purposes.",
     "Use SHA-256+ (or bcrypt/argon2 for passwords).",
     5),
    ("py-debugger", "Debugger left in code", Severity.LOW, PY,
     r"\bbreakpoint\s*\(\s*\)|^\s*import\s+pdb\b|pdb\.set_trace\s*\(",
     "Debuggers can leak internals or halt production.",
     "Remove debugger statements before committing.",
     5),
    ("py-sql-string", "Possible SQL built via string formatting", Severity.LOW, PY,
     r"(?i)\b(SELECT|INSERT\s+INTO|UPDATE|DELETE\s+FROM)\b.{0,60}"
     r"(%\s*\(|\.format\s*\(|f['\"])",
     "Formatting values into SQL invites SQL injection.",
     "Use parameterized queries / prepared statements.",
     5),
    ("js-eval", "Use of eval()", Severity.HIGH, JS,  # warden:ignore -- rule metadata, not real usage
     r"\beval\s*\(",
     "eval() can execute attacker-controlled script.",  # warden:ignore -- rule metadata, not real usage
     "Avoid eval; use JSON.parse or Function-scoped alternatives with validation.",
     5),
    ("js-innerhtml", "innerHTML assignment (XSS risk)", Severity.MEDIUM, JS,
     r"\.innerHTML\s*=",
     "innerHTML with untrusted data enables cross-site scripting.",
     "Use textContent or sanitize HTML with a trusted library.",
     5),
    ("js-dangerously-html", "dangerouslySetInnerHTML (XSS risk)", Severity.MEDIUM, JS,
     r"dangerouslySetInnerHTML",
     "Raw HTML rendering with untrusted data enables XSS.",
     "Sanitize with DOMPurify or avoid raw HTML.",
     5),
    ("js-document-write", "document.write()", Severity.MEDIUM, JS,
     r"\bdocument\.write(ln)?\s*\(",
     "document.write() with untrusted data enables XSS.",
     "Build DOM nodes explicitly instead.",
     5),
    ("js-child-process", "Spawning child processes", Severity.LOW, JS,
     r"require\(['\"]child_process['\"]\)|from\s+['\"]child_process['\"]",
     "Child processes fed with untrusted input enable command injection.",
     "Validate/escape all inputs passed to exec/spawn.",
     3),
    ("js-exec-call", "exec()/execSync() call", Severity.MEDIUM, JS,  # warden:ignore -- rule metadata, not real usage
     r"\.exec(Sync)?\s*\(",
     "Shell execution with untrusted input enables command injection.",
     "Prefer execFile/spawn with argument arrays.",
     5),
    ("js-weak-hash", "Weak hash (MD5/SHA1)", Severity.LOW, JS,
     r"createHash\(['\"](md5|sha1)['\"]\)",
     "MD5 and SHA1 are broken for security purposes.",
     "Use SHA-256+ (or bcrypt/argon2 for passwords).",
     5),
    ("js-console", "console.log/debug left in code", Severity.INFO, JS,
     r"\bconsole\.(log|debug)\s*\(",
     "Console output can leak internals and clutters production logs.",
     "Remove debug logging or gate it behind a debug flag.",
     3),
    ("go-exec", "os/exec usage", Severity.LOW, GO,
     r"\bexec\.Command\s*\(",
     "Executing external commands with untrusted input enables injection.",
     "Validate/escape inputs; prefer native Go libraries.",
     5),
    ("ruby-eval", "Use of eval/exec", Severity.HIGH, RUBY,
     r"\b(eval|exec|`)\s*\(?",
     "Dynamic code execution can run attacker-controlled code.",
     "Avoid eval/exec on untrusted input.",
     5),
    ("generic-deserialize", "Unsafe deserialization (Java/PHP)", Severity.MEDIUM, JVM | PHP,
     r"readObject\s*\(|unserialize\s*\(",
     "Deserializing untrusted data can lead to remote code execution.",
     "Avoid native deserialization of untrusted data.",
     5),
    ("cors-wildcard", "CORS wildcard origin", Severity.LOW, None,
     r"Access-Control-Allow-Origin['\"]?\s*[:=]\s*['\"]?\*",
     "A wildcard CORS origin lets any site read responses.",
     "Restrict to explicit trusted origins.",
     5),
    ("insecure-http-url", "Insecure http:// URL", Severity.INFO, None,
     r"\bhttp://[^\s'\"<>]+",
     "Plain HTTP traffic can be intercepted or modified.",
     "Use https:// where possible.",
     3),
    ("todo-marker", "TODO/FIXME marker", Severity.INFO, CODE,
     r"\b(TODO|FIXME|XXX|HACK)\b\s*:?",
     "Unresolved work marker in code.",
     "Track it in an issue or resolve it.",
     5),
]

_COMPILED = [
    (cid, title, sev, exts, re.compile(rx), msg, rem, cap)
    for cid, title, sev, exts, rx, msg, rem, cap in _RULES
]

_BENIGN_HTTP_RES = [
    re.compile(p, re.IGNORECASE)
    for p in (
        r"localhost", r"127\.0\.0\.1", r"0\.0\.0\.0", r"w3\.org", r"schemas?\.",
        r"example\.(com|org|net)", r"json-schema", r"ogp\.me", r"purl\.org",
        r"creativecommons\.org", r"xmlsoap\.org", r"iana\.org",
    )
]


def _is_benign_http(url: str) -> bool:
    return any(rx.search(url) for rx in _BENIGN_HTTP_RES)


def run(ctx: ScanContext) -> list[Finding]:
    findings: list[Finding] = []
    for rel in ctx.text_files:
        ext = splitext(rel)[1].lower()
        applicable = [r for r in _COMPILED if r[3] is None or ext in r[3]]
        if not applicable:
            continue
        text = ctx.read_text(rel)
        if text is None:
            continue
        counts: dict[str, int] = {}
        for lineno, raw_line in enumerate(text.splitlines(), 1):
            line = raw_line if len(raw_line) <= 2000 else raw_line[:2000]
            for check_id, title, severity, _exts, regex, message, remediation, cap in applicable:
                if counts.get(check_id, 0) >= cap:
                    continue
                for match in regex.finditer(line):
                    if check_id == "insecure-http-url" and _is_benign_http(match.group(0)):
                        continue
                    findings.append(
                        Finding(
                            scanner=NAME,
                            check_id=check_id,
                            severity=severity,
                            title=title,
                            path=rel,
                            line=lineno,
                            snippet=line.strip()[:220],
                            message=f"{message} ({rel}:{lineno})",
                            remediation=remediation,
                        )
                    )
                    counts[check_id] = counts.get(check_id, 0) + 1
                    if counts[check_id] >= cap:
                        break
    return findings
