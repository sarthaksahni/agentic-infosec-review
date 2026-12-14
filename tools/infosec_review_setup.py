#!/usr/bin/env python3
"""Interactive setup for Agentic Infosec Review: disclaimer, source path, report path.

Stores user settings under ~/.infosec-review/ (override with INFOSEC_REVIEW_HOME).
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

AUTHOR = "Sarthak Sawhney"
AUTHOR_EMAIL = "sarthaksahni@gmail.com"
AUTHOR_GITHUB = "sarthaksahni"
REPO_URL = "https://github.com/sarthaksahni/agentic-infosec-review"
SUITE_NAME = "Agentic Infosec Review"
SETTINGS_VERSION = 1
ACCEPTANCE_PHRASE = "I AGREE"


def config_home() -> Path:
    override = os.environ.get("INFOSEC_REVIEW_HOME", "").strip()
    if override:
        return Path(override).expanduser().resolve()
    return (Path.home() / ".infosec-review").resolve()


def tools_dir() -> Path:
    return Path(__file__).resolve().parent


def disclaimer_path() -> Path:
    return tools_dir() / "DISCLAIMER.txt"


def settings_path() -> Path:
    return config_home() / "settings.json"


def acceptance_path() -> Path:
    return config_home() / "disclaimer-acceptance.json"


def ensure_config_dir() -> Path:
    home = config_home()
    home.mkdir(parents=True, mode=0o700, exist_ok=True)
    return home


def load_json(path: Path) -> dict:
    if not path.is_file():
        return {}
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, OSError):
        return {}


def save_json(path: Path, data: dict) -> None:
    ensure_config_dir()
    path.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def read_disclaimer() -> str:
    path = disclaimer_path()
    if not path.is_file():
        return (
            f"{SUITE_NAME} is provided AS IS by {AUTHOR}. "
            "No liability for leaks, impact, third-party packages, or modifications. "
            f"Type {ACCEPTANCE_PHRASE} to continue only if you accept full responsibility."
        )
    return path.read_text(encoding="utf-8")


def disclaimer_accepted() -> bool:
    data = load_json(acceptance_path())
    return bool(data.get("accepted")) and data.get("acceptance_phrase") == ACCEPTANCE_PHRASE


def prompt(msg: str, default: str | None = None) -> str:
    suffix = f" [{default}]" if default else ""
    try:
        raw = input(f"{msg}{suffix}: ").strip()
    except EOFError:
        print("\nAborted (no interactive input).", file=sys.stderr)
        sys.exit(2)
    if not raw and default is not None:
        return default
    return raw


def prompt_path(msg: str, default: str | None = None, must_exist: bool = False) -> Path:
    while True:
        raw = prompt(msg, default)
        if not raw:
            print("Path is required.")
            continue
        path = Path(raw).expanduser()
        try:
            path = path.resolve()
        except OSError as exc:
            print(f"Invalid path: {exc}")
            continue
        if must_exist and not path.exists():
            create = prompt(f"Path does not exist ({path}). Create it? [y/N]", "N").lower()
            if create in ("y", "yes"):
                path.mkdir(parents=True, exist_ok=True)
            else:
                continue
        return path


def cmd_show_disclaimer(_: argparse.Namespace) -> int:
    print(read_disclaimer())
    return 0


def accept_disclaimer_interactive() -> None:
    print(read_disclaimer())
    print()
    print(f"To accept, type exactly: {ACCEPTANCE_PHRASE}")
    print("To decline, type anything else or press Ctrl-C.")
    answer = prompt("Acceptance")
    if answer != ACCEPTANCE_PHRASE:
        print("Disclaimer not accepted. Exiting without saving settings.", file=sys.stderr)
        sys.exit(1)

    name = prompt("Your name (for acceptance record)", os.environ.get("USER", ""))
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    record = {
        "accepted": True,
        "acceptance_phrase": ACCEPTANCE_PHRASE,
        "accepted_by": name,
        "accepted_at_utc": now,
        "author": AUTHOR,
        "author_email": AUTHOR_EMAIL,
        "author_github": AUTHOR_GITHUB,
        "repository": REPO_URL,
        "suite": SUITE_NAME,
        "disclaimer_file": str(disclaimer_path()),
        "disclaimer_sha256": _sha256_file(disclaimer_path()),
        "note": (
            f"User accepts the Software AS IS from {AUTHOR} <{AUTHOR_EMAIL}> "
            f"(@{AUTHOR_GITHUB}); author is not liable for leaks, project impact, "
            "third-party packages, agent hosts, or user/agent modifications."
        ),
    }
    save_json(acceptance_path(), record)
    # Keep a copy of the accepted text for audit
    dest = config_home() / "DISCLAIMER.accepted.txt"
    dest.write_text(read_disclaimer(), encoding="utf-8")
    try:
        os.chmod(dest, 0o600)
    except OSError:
        pass
    print(f"Disclaimer acceptance saved → {acceptance_path()}")


def _sha256_file(path: Path) -> str | None:
    if not path.is_file():
        return None
    import hashlib

    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def cmd_setup(args: argparse.Namespace) -> int:
    ensure_config_dir()
    existing = load_json(settings_path())

    if not disclaimer_accepted() or args.reaccept:
        accept_disclaimer_interactive()
    else:
        print(f"Disclaimer already accepted ({acceptance_path()}). Use --reaccept to renew.")

    cwd = Path.cwd().resolve()
    default_source = existing.get("source_path") or str(cwd)
    default_report = existing.get("report_path") or str(Path(default_source) / "security-review")

    print()
    print("Project paths")
    print("-------------")
    source = prompt_path(
        "Absolute path to the source code / project under review",
        default_source,
        must_exist=True,
    )
    default_report = existing.get("report_path") or str(source / "security-review")
    report = prompt_path(
        "Absolute path where review reports / security-review artifacts should be created",
        default_report,
        must_exist=False,
    )
    if not report.exists():
        create = prompt(f"Create report directory {report}?", "Y").lower()
        if create in ("y", "yes", ""):
            report.mkdir(parents=True, exist_ok=True)

    settings = {
        "version": SETTINGS_VERSION,
        "source_path": str(source),
        "report_path": str(report),
        "updated_at_utc": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "author_attribution": AUTHOR,
        "author_email": AUTHOR_EMAIL,
        "author_github": AUTHOR_GITHUB,
        "repository": REPO_URL,
        "suite": SUITE_NAME,
    }
    save_json(settings_path(), settings)
    print()
    print(f"Settings saved → {settings_path()}")
    print(f"  source_path = {source}")
    print(f"  report_path = {report}")
    print()
    print("Agents should run workspace init with these paths (see orchestrator Step 0).")
    return 0


def cmd_show(_: argparse.Namespace) -> int:
    home = config_home()
    print(f"config_home: {home}")
    print(f"disclaimer_accepted: {disclaimer_accepted()}")
    acc = load_json(acceptance_path())
    if acc:
        print(f"accepted_by: {acc.get('accepted_by')}")
        print(f"accepted_at_utc: {acc.get('accepted_at_utc')}")
    settings = load_json(settings_path())
    if not settings:
        print("settings: (none — run: python3 tools/infosec_review_setup.py setup)")
        return 1
    print(f"source_path: {settings.get('source_path')}")
    print(f"report_path: {settings.get('report_path')}")
    print(f"updated_at_utc: {settings.get('updated_at_utc')}")
    return 0


def cmd_check(_: argparse.Namespace) -> int:
    """Exit 0 only if disclaimer accepted and paths are set and source exists."""
    if not disclaimer_accepted():
        print("FAIL: disclaimer not accepted", file=sys.stderr)
        return 1
    settings = load_json(settings_path())
    source = settings.get("source_path")
    report = settings.get("report_path")
    if not source or not report:
        print("FAIL: source_path / report_path not set", file=sys.stderr)
        return 1
    if not Path(source).expanduser().exists():
        print(f"FAIL: source_path does not exist: {source}", file=sys.stderr)
        return 1
    print("OK")
    print(f"source_path={source}")
    print(f"report_path={report}")
    return 0


def cmd_export_env(_: argparse.Namespace) -> int:
    """Print shell exports for source/report paths (for init scripts)."""
    if not disclaimer_accepted():
        print("echo 'infosec-review: disclaimer not accepted' >&2; false")
        return 1
    settings = load_json(settings_path())
    source = settings.get("source_path")
    report = settings.get("report_path")
    if not source or not report:
        print("echo 'infosec-review: run setup first' >&2; false")
        return 1
    # Safe-ish single-quoted export

    def sh_quote(s: str) -> str:
        return "'" + s.replace("'", "'\"'\"'") + "'"

    print(f"export INFOSEC_REVIEW_SOURCE={sh_quote(source)}")
    print(f"export INFOSEC_REVIEW_REPORT={sh_quote(report)}")
    print(f"export INFOSEC_REVIEW_HOME={sh_quote(str(config_home()))}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description=f"{SUITE_NAME} user setup (disclaimer + paths → ~/.infosec-review)",
    )
    sub = p.add_subparsers(dest="command", required=True)

    sp = sub.add_parser("setup", help="Interactive disclaimer + source/report paths")
    sp.add_argument(
        "--reaccept",
        action="store_true",
        help="Force re-display and re-acceptance of the disclaimer",
    )
    sp.set_defaults(func=cmd_setup)

    sub.add_parser("show-disclaimer", help="Print the full disclaimer").set_defaults(
        func=cmd_show_disclaimer
    )
    sub.add_parser("show", help="Show saved settings and acceptance status").set_defaults(
        func=cmd_show
    )
    sub.add_parser(
        "check",
        help="Exit 0 if disclaimer accepted and paths usable",
    ).set_defaults(func=cmd_check)
    sub.add_parser(
        "export-env",
        help="Print export INFOSEC_REVIEW_SOURCE/REPORT for shell eval",
    ).set_defaults(func=cmd_export_env)
    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return int(args.func(args))


if __name__ == "__main__":
    sys.exit(main())
