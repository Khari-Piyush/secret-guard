"""secretguard CLI — secret detection and prevention for Git repositories.

Subcommands
-----------
  init              Install SecretGuard hooks into the current repo's .git/hooks/
  scan [path]       Scan staged diff (no path) or a file/directory tree
  status            Show hook installation state and .secretguardignore entries
  ignore <string>   Append an entry to .secretguardignore
  uninstall         Remove SecretGuard hooks from the current repo

Exit codes: 0 = clean / success, 1 = secret found / error.
"""

import argparse
import os
import subprocess
import sys
from pathlib import Path

try:
    from detector.allowlist import load as load_allowlist
    from detector.scanner import scan_text
except ImportError:
    print(
        "error: detector package not importable — run `pip install -e .` from the repo root.",
        file=sys.stderr,
    )
    sys.exit(1)

from secretguard.hook import get_staged_diff, parse_added_lines

_MARKER = "SecretGuard"
_SKIP_DIRS = {
    ".git", ".hg", ".svn",
    "venv", ".venv", "env",
    "__pycache__", ".pytest_cache",
    "node_modules", ".tox",
    "dist", "build", ".eggs",
}


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _repo_root():
    """Return the git repo root, or None if not inside a repo."""
    result = subprocess.run(
        ["git", "rev-parse", "--show-toplevel"],
        capture_output=True, text=True,
    )
    return result.stdout.strip() if result.returncode == 0 else None


def _git_hooks_dir(repo_root):
    return Path(repo_root) / ".git" / "hooks"


def _is_text_file(path):
    """Return True when the first 8 KB of a file contain no null bytes."""
    try:
        with open(path, "rb") as fh:
            return b"\x00" not in fh.read(8192)
    except (OSError, PermissionError):
        return False


def _walk_files(root):
    """Yield Path objects for every non-binary file under root, skipping known noise dirs."""
    root = Path(root)
    if root.is_file():
        yield root
        return
    for entry in root.rglob("*"):
        if not entry.is_file():
            continue
        if any(part in _SKIP_DIRS for part in entry.parts):
            continue
        if _is_text_file(entry):
            yield entry


def _make_launcher(python_exe):
    """Return sh-compatible pre-commit hook content that calls the installed secretguard.hook.

    Uses the absolute path to sys.executable so the hook always runs under the
    Python that has secretguard-cli installed, regardless of what 'python' is on PATH
    in the target repo's shell environment.  Backslashes are converted to forward
    slashes so the path is valid inside Git's bundled sh on Windows.
    """
    exe = python_exe.replace("\\", "/")
    return (
        "#!/bin/sh\n"
        "# SecretGuard pre-commit hook\n"
        f'exec "{exe}" -m secretguard.hook\n'
    )


def _print_findings(blocking, allowlisted_count):
    if blocking:
        print(f"\nSecretGuard: {len(blocking)} secret(s) detected!\n")
        for f in blocking:
            print(f"  {f['file']}:{f['line']} [{f['type']}] ({f['method']}) -> {f['masked_sample']}")
        if allowlisted_count:
            print(f"\n  ({allowlisted_count} allowlisted finding(s) not shown)")
        print()
    else:
        suffix = f" ({allowlisted_count} allowlisted)" if allowlisted_count else ""
        print(f"Clean. No secrets detected.{suffix}")


# ---------------------------------------------------------------------------
# Subcommand: init
# ---------------------------------------------------------------------------

def cmd_init(args):
    repo_root = _repo_root()
    if not repo_root:
        print("error: not inside a git repository.", file=sys.stderr)
        sys.exit(1)

    dst_dir = _git_hooks_dir(repo_root)
    dst_dir.mkdir(parents=True, exist_ok=True)

    hooks = {
        "pre-commit": _make_launcher(sys.executable),
        "pre-push": "#!/bin/sh\n# SecretGuard pre-push hook\n# (reserved for future use)\n",
    }

    for hook_name, content in hooks.items():
        dst = dst_dir / hook_name
        dst.write_text(content, encoding="utf-8")
        if os.name != "nt":  # chmod +x on Unix/macOS
            dst.chmod(dst.stat().st_mode | 0o111)
        print(f"Installed {hook_name} -> {dst}")

    print(f"\nDone. SecretGuard hooks are active for this repository.")
    print(f"  (Python: {sys.executable})")


# ---------------------------------------------------------------------------
# Subcommand: scan
# ---------------------------------------------------------------------------

def cmd_scan(args):
    repo_root = _repo_root()
    allowlist = load_allowlist(repo_root=repo_root) if repo_root else load_allowlist()

    findings = []
    scan_path = getattr(args, "path", None)

    if scan_path is None:
        # Staged diff only — reuse the same diff parsing the hook uses
        for filename, line_no, content in parse_added_lines(get_staged_diff()):
            for finding in scan_text(content, filename=filename, allowlist=allowlist):
                finding["line"] = line_no
                findings.append(finding)
    else:
        target = Path(scan_path)
        if not target.exists():
            print(f"error: path not found: {scan_path}", file=sys.stderr)
            sys.exit(1)
        cwd = Path.cwd()
        for file_path in _walk_files(target):
            try:
                content = file_path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            try:
                rel = str(file_path.relative_to(cwd))
            except ValueError:
                rel = str(file_path)
            for finding in scan_text(content, filename=rel, allowlist=allowlist):
                findings.append(finding)

    blocking = [f for f in findings if f["status"] == "blocked"]
    allowlisted_count = sum(1 for f in findings if f["status"] == "allowlisted")

    _print_findings(blocking, allowlisted_count)
    sys.exit(1 if blocking else 0)


# ---------------------------------------------------------------------------
# Subcommand: status
# ---------------------------------------------------------------------------

def cmd_status(args):
    repo_root = _repo_root()
    if not repo_root:
        print("error: not inside a git repository.", file=sys.stderr)
        sys.exit(1)

    print("Hooks:")
    hooks_dir = _git_hooks_dir(repo_root)
    for hook_name in ("pre-commit", "pre-push"):
        hook_path = hooks_dir / hook_name
        if hook_path.exists():
            try:
                text = hook_path.read_text(encoding="utf-8", errors="replace")
                state = "installed (SecretGuard)" if _MARKER in text else "present (not SecretGuard)"
            except OSError:
                state = "present (unreadable)"
        else:
            state = "not installed"
        print(f"  {hook_name}: {state}")

    print("\nAllowlist (.secretguardignore):")
    ignore_path = Path(repo_root) / ".secretguardignore"
    if ignore_path.exists():
        entries = [
            ln.strip()
            for ln in ignore_path.read_text(encoding="utf-8-sig").splitlines()
            if ln.strip() and not ln.strip().startswith("#")
        ]
        if entries:
            for entry in entries:
                print(f"  {entry}")
        else:
            print("  (no active entries)")
    else:
        print("  not present")


# ---------------------------------------------------------------------------
# Subcommand: ignore
# ---------------------------------------------------------------------------

def cmd_ignore(args):
    repo_root = _repo_root() or os.getcwd()
    ignore_path = Path(repo_root) / ".secretguardignore"
    entry = args.string.strip()

    if ignore_path.exists():
        lines = ignore_path.read_text(encoding="utf-8-sig").splitlines()
        if entry in lines:
            print(f"Already in .secretguardignore: {entry}")
            return

    with open(ignore_path, "a", encoding="utf-8") as fh:
        fh.write(f"{entry}\n")
    print(f"Added to .secretguardignore: {entry}")


# ---------------------------------------------------------------------------
# Subcommand: uninstall
# ---------------------------------------------------------------------------

def cmd_uninstall(args):
    repo_root = _repo_root()
    if not repo_root:
        print("error: not inside a git repository.", file=sys.stderr)
        sys.exit(1)

    hooks_dir = _git_hooks_dir(repo_root)
    removed_any = False
    for hook_name in ("pre-commit", "pre-push"):
        hook_path = hooks_dir / hook_name
        if not hook_path.exists():
            print(f"  {hook_name}: not installed — skipped")
            continue
        try:
            text = hook_path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            print(f"  {hook_name}: unreadable — skipped")
            continue
        if _MARKER not in text:
            print(f"  {hook_name}: not a SecretGuard hook — skipped")
            continue
        hook_path.unlink()
        print(f"  {hook_name}: removed")
        removed_any = True

    if not removed_any:
        print("No SecretGuard hooks found to remove.")
    else:
        print("\nDone. SecretGuard hooks uninstalled.")


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(
        prog="secretguard",
        description="Secret detection and prevention for Git repositories.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("init", help="Install SecretGuard git hooks into the current repo")

    scan_p = sub.add_parser(
        "scan",
        help="Scan for secrets (default: staged diff; pass a path to scan a tree)",
    )
    scan_p.add_argument(
        "path",
        nargs="?",
        default=None,
        metavar="PATH",
        help="File or directory to scan. Omit to scan the staged diff.",
    )

    sub.add_parser("status", help="Show hook status and .secretguardignore entries")

    ignore_p = sub.add_parser("ignore", help="Add a value or glob pattern to .secretguardignore")
    ignore_p.add_argument("string", metavar="VALUE_OR_PATTERN", help="Entry to allowlist")

    sub.add_parser("uninstall", help="Remove SecretGuard hooks from the current repo")

    args = parser.parse_args()
    dispatch = {
        "init": cmd_init,
        "scan": cmd_scan,
        "status": cmd_status,
        "ignore": cmd_ignore,
        "uninstall": cmd_uninstall,
    }
    dispatch[args.command](args)


if __name__ == "__main__":
    main()
