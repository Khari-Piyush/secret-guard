import fnmatch
import os

_GLOB_CHARS = frozenset("*?[")


class Allowlist:
    def __init__(self, path_patterns, value_patterns):
        self._path_patterns = path_patterns   # list of glob strings matched against file paths
        self._value_patterns = value_patterns  # set of exact strings matched against candidate values

    def is_file_ignored(self, filepath):
        """Return True if filepath matches any glob pattern in the allowlist."""
        normalized = filepath.replace("\\", "/")
        return any(fnmatch.fnmatch(normalized, pat) for pat in self._path_patterns)

    def is_value_ignored(self, value):
        """Return True if value exactly matches any known-placeholder entry in the allowlist."""
        return value in self._value_patterns


def load(repo_root=None):
    """Read .secretguardignore from repo_root (defaults to cwd) and return an Allowlist.

    File format — one entry per line:
      - Lines containing * ? [ are treated as glob path patterns (matched against file paths).
      - All other non-blank, non-comment lines are treated as exact value strings to ignore.
      - Lines starting with # are comments.
    """
    if repo_root is None:
        repo_root = os.getcwd()

    path_patterns = []
    value_patterns = set()

    ignore_path = os.path.join(repo_root, ".secretguardignore")
    try:
        with open(ignore_path, encoding="utf-8-sig") as fh:
            for raw_line in fh:
                entry = raw_line.strip()
                if not entry or entry.startswith("#"):
                    continue
                if any(c in entry for c in _GLOB_CHARS):
                    path_patterns.append(entry)
                else:
                    value_patterns.add(entry)
    except FileNotFoundError:
        pass

    return Allowlist(path_patterns, value_patterns)
