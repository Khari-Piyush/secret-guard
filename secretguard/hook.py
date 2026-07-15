"""Git pre-commit hook implementation.

Invoked by the generated launcher via:  python -m secretguard.hook

No sys.path manipulation here — detector is an installed package.
Shared helpers (get_staged_diff, parse_added_lines) are also imported
by cli.py for the `secretguard scan` subcommand, so they live here once.
"""

import re
import subprocess
import sys

from detector.allowlist import load as load_allowlist
from detector.scanner import scan_text

API_URL = "http://localhost:5000/api/detections"


def _repo_root():
    result = subprocess.run(
        ["git", "rev-parse", "--show-toplevel"],
        capture_output=True, text=True,
    )
    return result.stdout.strip() if result.returncode == 0 else None


def get_staged_diff():
    result = subprocess.run(
        ["git", "diff", "--cached", "--unified=0"],
        capture_output=True, text=True,
    )
    return result.stdout


def parse_added_lines(diff_text):
    """Yield (filename, line_number, line_content) for each added (+) line in a unified diff."""
    current_file = None
    current_line = None
    for raw in diff_text.splitlines():
        if raw.startswith("diff --git") or raw.startswith("index ") or raw.startswith("--- "):
            continue
        if raw.startswith("+++ "):
            path = raw[4:].strip()
            current_file = path[2:] if path.startswith("b/") else path
            continue
        if raw.startswith("@@"):
            m = re.search(r"\+(\d+)", raw)
            if m:
                current_line = int(m.group(1))
            continue
        if raw.startswith("+"):
            if current_line is not None:
                yield (current_file or "<staged>", current_line, raw[1:])
                current_line += 1
            continue
        if raw.startswith("-"):
            continue
        if current_line is not None:
            current_line += 1


def log_findings(findings):
    """Best-effort POST to the Flask API; a stopped server must never block the commit."""
    try:
        import requests
        requests.post(API_URL, json={"findings": findings}, timeout=2)
    except Exception:
        pass


def main():
    """Called by the generated pre-commit hook launcher."""
    repo_root = _repo_root()
    allowlist = load_allowlist(repo_root=repo_root) if repo_root else load_allowlist()

    findings = []
    for filename, line_no, content in parse_added_lines(get_staged_diff()):
        for finding in scan_text(content, filename=filename, allowlist=allowlist):
            finding["line"] = line_no
            findings.append(finding)

    blocking = [f for f in findings if f["status"] == "blocked"]

    if blocking:
        print("\nSecretGuard: potential secret(s) detected - commit blocked!\n")
        for f in blocking:
            print(f"  {f['file']}:{f['line']} [{f['type']}] ({f['method']}) -> {f['masked_sample']}")
        log_findings(blocking)
        print("\nRemove the secret (or move it to an environment variable) and commit again.\n")
        sys.exit(1)

    sys.exit(0)


if __name__ == "__main__":
    main()
