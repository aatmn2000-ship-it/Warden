"""Warden command-line interface (stdlib argparse; no third-party deps)."""

from __future__ import annotations

import argparse
import json
import os
import sys

from . import __version__
from .config import WardenConfig, default_config
from .engines import instantiate_engines
from .models import Severity, severity_from
from .orchestrator import scan
from .reports import get_reporter


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="warden",
        description="Warden v0.1 - Universal Repository Security Scanner.",
    )
    p.add_argument("--version", action="version", version=f"warden {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    # scan ----------------------------------------------------------------
    s = sub.add_parser("scan", help="Scan a GitHub repo or local directory.")
    s.add_argument(
        "target", help="GitHub URL (https/ssh), 'owner/repo', or a local path."
    )
    s.add_argument(
        "-o",
        "--out-dir",
        default=None,
        help="Directory for report files (default: ./warden-reports).",
    )
    s.add_argument(
        "-f",
        "--format",
        "--formats",
        dest="formats",
        default="json,markdown",
        help="Comma-separated report formats: json,markdown,sarif,html "
        "(default: json,markdown).",
    )
    s.add_argument("--config", default=None, help="Path to a warden.json/warden.toml.")
    s.add_argument(
        "--ref",
        default=None,
        help="For remote repos, clone this ref (branch/tag/commit).",
    )
    s.add_argument(
        "--workdir",
        default=None,
        help="Where to clone remote repos (default: temp dir).",
    )
    s.add_argument(
        "--min-severity",
        default=None,
        help="Drop findings below this severity (info/low/medium/high).",
    )
    s.add_argument(
        "--no-discover-config",
        action="store_true",
        help="Do not auto-load a warden config found inside the repo.",
    )
    s.add_argument(
        "--show", action="store_true", help="Also print a Markdown report to stdout."
    )
    s.set_defaults(func=cmd_scan)

    # engines -------------------------------------------------------------
    e = sub.add_parser("engines", help="List detection engines and availability.")
    e.set_defaults(func=cmd_engines)

    # demo ----------------------------------------------------------------
    d = sub.add_parser(
        "demo-target", help="Create a deliberately vulnerable demo repo."
    )
    d.add_argument(
        "dir",
        nargs="?",
        default="demo-app",
        help="Directory to create (default: ./demo-app).",
    )
    d.add_argument("--git", action="store_true", help="git init the demo repo as well.")
    d.set_defaults(func=cmd_demo)
    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args) or 0
    except KeyboardInterrupt:
        return 130
    except Exception as exc:  # surface clean error and exit non-zero
        print(f"warden: error: {exc}", file=sys.stderr)
        return 2


# ---------------------------------------------------------------------- cmds
def cmd_scan(args) -> int:
    cfg = None
    if args.config:
        cfg = WardenConfig.load(args.config)
    if cfg is None and args.min_severity:
        cfg = default_config() if cfg is None else cfg
        cfg.min_severity = severity_from(args.min_severity)

    result = scan(
        args.target,
        config=cfg,
        workdir=args.workdir,
        ref=args.ref,
        discover_config=not args.no_discover_config,
    )
    result.compute_summary()
    assert result.summary is not None
    s = result.summary
    print(
        f"\nWarden scan complete for {result.repository.get('source') or args.target}"
    )
    print(
        f"  engines ran/skipped: "
        f"{sum(1 for e in result.engines if e.status == 'ran')}/"
        f"{sum(1 for e in result.engines if e.status == 'skipped')}"
    )
    for e in result.engines:
        if e.status == "skipped" and e.skipped_reason:
            print(f"    - {e.engine}: skipped ({e.skipped_reason[:90]})")
        elif e.status == "error":
            print(f"    - {e.engine}: ERROR {e.error}")
    print(
        f"  findings: {s.after_dedup} "
        f"(raw {s.total_findings}, {s.removed_as_duplicates} deduplicated)"
    )
    if s.by_severity:
        print(
            "  by severity: "
            + ", ".join(
                f"{k}={v}"
                for k, v in sorted(
                    s.by_severity.items(), key=lambda kv: -Severity(kv[0]).rank
                )
            )
        )

    formats = [f.strip() for f in args.formats.split(",") if f.strip()]
    out_dir = args.out_dir or os.path.join(os.getcwd(), "warden-reports")
    os.makedirs(out_dir, exist_ok=True)
    written = []
    for fmt in formats:
        reporter = get_reporter(fmt)
        ext = {
            "json": "json",
            "markdown": "md",
            "md": "md",
            "sarif": "sarif",
            "html": "html",
        }.get(fmt.lower(), fmt.lower())
        body = reporter().format(result)
        path = os.path.join(out_dir, f"report.{ext}")
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(body if isinstance(body, str) else json.dumps(body))
        written.append(path)
        print(f"  wrote {path}")
    if args.show and "markdown" not in formats:
        print("\n" + get_reporter("markdown")().format(result))
    return 0


def cmd_engines(args) -> int:
    cfg = default_config()
    engines = instantiate_engines(cfg.engines)
    print(f"{'engine':<10} {'category':<12} {'binary':<14} status")
    print("-" * 52)
    for e in engines:
        ok, reason = e.availability()
        status = "available" if ok else "not installed"
        print(f"{e.name:<10} {category_of(e.name):<12} {e.default_binary:<14} {status}")
        if not ok and reason:
            print(f"    {reason}")
    print("\nScan categories: secrets, code, dependency, container, iaac, actions")
    return 0


def category_of(name: str) -> str:
    return {
        "gitleaks": "secrets",
        "semgrep": "code",
        "osv": "dependency",
        "trivy": "dependency/container",
        "checkov": "iaac",
        "zizmor": "actions",
    }.get(name, "?")


def cmd_demo(args) -> int:
    from .demo import create_demo_repo

    path = create_demo_repo(args.dir, git_init=args.git)
    print(f"Created demo repository (deliberately vulnerable) at: {path}")
    print("Try:  warden scan " + path)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
